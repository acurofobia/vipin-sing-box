package libbox

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/certificate"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	dnsLeaseProtocolVersion     = 1
	dnsBootstrapProtocolVersion = 2
	dnsSubProtocolVersion       = 3
	dnsSubOpStart               = 1
	dnsSubOpFetch               = 2
	dnsLeaseHKDFInfo            = "vipin-dns-lease-v1"
	dnsBootstrapHKDFInfo        = "vipin-dns-bootstrap-v2"
	dnsSubHKDFInfo              = "vipin-dns-sub-v3"
	dnsLeaseHeaderLen           = 16
	dnsBootstrapHeaderLen       = 37
	dnsSubStartHeaderLen        = 38
	dnsSubFetchHeaderLen        = 16
	dnsLeaseMaxLabelLen         = 63

	dnsLeaseStatusOK                     = 0
	dnsLeaseStatusDeviceRevoked          = 1
	dnsLeaseStatusDeviceLimitReached     = 2
	dnsLeaseStatusNotAllowed             = 3
	dnsLeaseStatusBypassTariffRequired   = 4
	dnsLeaseStatusBindingNotReady        = 5
	dnsLeaseStatusTemporarilyUnavailable = 6

	dnsSubStatusOK       = 0
	dnsSubStatusPending  = 1
	dnsSubStatusNotFound = 2
	dnsSubStatusExpired  = 3
	dnsSubStatusTooLarge = 4
	dnsSubStatusError    = 5

	dnsSubFlagWantTurnBroker = 1 << 0
	dnsSubFlagWantVLESS      = 1 << 1
	dnsSubFlagAllowGzip      = 1 << 2

	dnsSubRespFlagGzip    = 1 << 0
	dnsSubRespFlagVipinV2 = 1 << 1

	dnsSubDefaultTXTChunkSize  = 640
	dnsSubDefaultAAAAChunkSize = 360
	dnsSubMaxPipeline          = 4
	dnsSubMaxTransferBytes     = 48 * 1024
	dnsSubMaxChunks            = 64

	dnsLeaseQuirkOmitRequestedAddressFamily = 1 << 0
	dnsLeaseQuirkSendRefreshZeroOnClose     = 1 << 1
)

var defaultDNSLeaseResolvers = []string{
	"dot://77.88.8.8:853#common.dot.dns.yandex.net",
	"dot://77.88.8.1:853#common.dot.dns.yandex.net",
	"tcp://77.88.8.8:53",
	"udp://77.88.8.8:53",
}

// dnsLeaseTLSConfigHook is nil in production (always enforcing strict TLS
// verification). Unit tests may install a custom root CA for localhost DoT.
var dnsLeaseTLSConfigHook func(serverName string) *tls.Config

var (
	androidRootPoolOnce sync.Once
	androidRootPool     *x509.CertPool
)

// androidTLSRootPool returns the Android system CA store via sing-box's JNI
// certificate store. Go's stdlib crypto/x509 cannot read Android 14+ APEX
// Conscrypt CA roots without it. On non-Android platforms returns nil (stdlib).
func androidTLSRootPool() *x509.CertPool {
	if !C.IsAndroid {
		return nil
	}
	androidRootPoolOnce.Do(func() {
		store, err := certificate.NewStore(context.Background(), logger.NOP(), option.CertificateOptions{})
		if err == nil && store != nil && store.Pool() != nil {
			androidRootPool = store.Pool()
			return
		}
		fallback, ferr := certificate.NewStore(context.Background(), logger.NOP(), option.CertificateOptions{
			Store: C.CertificateStoreMozilla,
		})
		if ferr == nil && fallback != nil {
			androidRootPool = fallback.Pool()
		}
	})
	return androidRootPool
}

type dnsLeaseRequest struct {
	UID           uint32   `json:"uid"`
	LeaseToken    string   `json:"lease_token"`
	HWID          string   `json:"hwid"`
	Zone          string   `json:"zone"`
	Resolvers     []string `json:"resolvers"`
	SystemDNS     []string `json:"system_dns"`
	ForceRotate   bool     `json:"force_rotate"`
	Streams       int      `json:"streams"`
	FailedServers []string `json:"failed_servers"`
	TimeoutMs     int      `json:"timeout_ms"`
}

type dnsLeaseEndpointJSON struct {
	Host      string `json:"host"`
	DTLSPort  int    `json:"dtls_port"`
	RawPort   int    `json:"raw_port"`
	WGPort    int    `json:"wg_port"`
	Password  string `json:"password"`
	BindingID string `json:"binding_id"`
}

type dnsLeaseQuirksJSON struct {
	OmitRequestedAddressFamily bool `json:"omit_requested_address_family"`
	SendRefreshZeroOnClose     bool `json:"send_refresh_zero_on_close"`
}

type dnsLeaseBodyJSON struct {
	LeaseID       string             `json:"lease_id"`
	Provider      string             `json:"provider"`
	Username      string             `json:"username"`
	Credential    string             `json:"credential"`
	Servers       []string           `json:"servers"`
	BackupServers []string           `json:"backup_servers"`
	Streams       int                `json:"streams"`
	Transports    []string           `json:"transports"`
	Quirks        dnsLeaseQuirksJSON `json:"quirks"`
	ExpiresAt     string             `json:"expires_at"`
	RefreshAfter  string             `json:"refresh_after"`
}

type dnsLeaseResponseJSON struct {
	Status               int                   `json:"status"`
	StatusCode           string                `json:"status_code"`
	DeviceAccessRevision int64                 `json:"device_access_revision"`
	Resolver             string                `json:"resolver,omitempty"`
	QType                string                `json:"qtype,omitempty"`
	Endpoint             *dnsLeaseEndpointJSON `json:"endpoint,omitempty"`
	Lease                *dnsLeaseBodyJSON     `json:"lease,omitempty"`
}

func dnsLeaseStatusName(code int) string {
	switch code {
	case dnsLeaseStatusOK:
		return "ok"
	case dnsLeaseStatusDeviceRevoked:
		return "device_revoked"
	case dnsLeaseStatusDeviceLimitReached:
		return "device_limit_reached"
	case dnsLeaseStatusNotAllowed:
		return "not_allowed"
	case dnsLeaseStatusBypassTariffRequired:
		return "bypass_tariff_required"
	case dnsLeaseStatusBindingNotReady:
		return "binding_not_ready"
	default:
		return "temporarily_unavailable"
	}
}

func deriveDNSLeaseKey(leaseToken string) ([]byte, error) {
	r := hkdf.New(sha256.New, []byte(leaseToken), nil, []byte(dnsLeaseHKDFInfo))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func dnsLeaseHWIDPrefix(hwid string) [16]byte {
	sum := sha256.Sum256([]byte("wdtt-turn-device-v1:" + strings.TrimSpace(hwid)))
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func encodeDNSLeaseQName(req dnsLeaseRequest, nowUnix uint32) (string, []byte, []byte, error) {
	zone := strings.Trim(strings.TrimSpace(strings.ToLower(req.Zone)), ".")
	if zone == "" || req.UID == 0 || strings.TrimSpace(req.LeaseToken) == "" || strings.TrimSpace(req.HWID) == "" {
		return "", nil, nil, errors.New("incomplete DNS lease request")
	}
	key, err := deriveDNSLeaseKey(req.LeaseToken)
	if err != nil {
		return "", nil, nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", nil, nil, err
	}

	reqNonce := make([]byte, 11)
	if _, err := io.ReadFull(rand.Reader, reqNonce); err != nil {
		return "", nil, nil, err
	}
	header := make([]byte, dnsLeaseHeaderLen)
	header[0] = dnsLeaseProtocolVersion
	binary.BigEndian.PutUint32(header[1:5], req.UID)
	copy(header[5:16], reqNonce)

	var failedIPs [][4]byte
	for _, raw := range req.FailedServers {
		host := strings.TrimSpace(raw)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if ip := net.ParseIP(host).To4(); ip != nil {
			var b [4]byte
			copy(b[:], ip)
			failedIPs = append(failedIPs, b)
			if len(failedIPs) >= 4 {
				break
			}
		}
	}

	streams := req.Streams
	if streams < 0 {
		streams = 0
	}
	if streams > 12 {
		streams = 12
	}
	var flags byte
	if req.ForceRotate {
		flags |= 0x01
	}
	flags |= byte((streams & 0x0F) << 1)

	prefix := dnsLeaseHWIDPrefix(req.HWID)
	plain := make([]byte, 0, 22+4*len(failedIPs))
	plain = append(plain, prefix[:]...)
	plain = append(plain, flags)
	plain = binary.BigEndian.AppendUint32(plain, nowUnix)
	plain = append(plain, byte(len(failedIPs)))
	for _, ip4 := range failedIPs {
		plain = append(plain, ip4[:]...)
	}

	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x01
	copy(nonce[1:], reqNonce)

	ct := aead.Seal(nil, nonce, plain, header)
	rawPacket := make([]byte, 0, len(header)+len(ct))
	rawPacket = append(rawPacket, header...)
	rawPacket = append(rawPacket, ct...)

	b32 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawPacket))
	var labels []string
	for i := 0; i < len(b32); i += dnsLeaseMaxLabelLen {
		end := i + dnsLeaseMaxLabelLen
		if end > len(b32) {
			end = len(b32)
		}
		labels = append(labels, b32[i:end])
	}
	fqdn := strings.Join(labels, ".") + "." + zone + "."
	return fqdn, header, key, nil
}

func readU8Str(buf []byte, off int) (string, int, error) {
	if off >= len(buf) {
		return "", off, errors.New("truncated u8 string length")
	}
	n := int(buf[off])
	off++
	if off+n > len(buf) {
		return "", off, errors.New("truncated u8 string body")
	}
	return string(buf[off : off+n]), off + n, nil
}

func readIPv4PortList(buf []byte, off int) ([]string, int, error) {
	if off >= len(buf) {
		return nil, off, errors.New("truncated server list length")
	}
	count := int(buf[off])
	off++
	if off+count*6 > len(buf) {
		return nil, off, errors.New("truncated server list body")
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		ip := net.IPv4(buf[off], buf[off+1], buf[off+2], buf[off+3]).String()
		port := binary.BigEndian.Uint16(buf[off+4 : off+6])
		out = append(out, fmt.Sprintf("%s:%d", ip, port))
		off += 6
	}
	return out, off, nil
}

func decryptDNSLeaseResponse(ciphertext, header, key []byte) (*dnsLeaseResponseJSON, error) {
	if len(header) != dnsLeaseHeaderLen {
		return nil, errors.New("invalid request header")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x02
	copy(nonce[1:], header[5:16])

	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, fmt.Errorf("DNS lease AEAD open failed: %w", err)
	}
	return parseDNSLeaseResponsePlaintext(plain)
}

func parseDNSLeaseResponsePlaintext(plain []byte) (*dnsLeaseResponseJSON, error) {
	if len(plain) < 9 {
		return nil, errors.New("DNS lease payload too short")
	}
	status := int(plain[0])
	revision := int64(binary.BigEndian.Uint64(plain[1:9]))
	resp := &dnsLeaseResponseJSON{
		Status:               status,
		StatusCode:           dnsLeaseStatusName(status),
		DeviceAccessRevision: revision,
	}
	if status != dnsLeaseStatusOK {
		return resp, nil
	}
	off := 9
	host, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	if off+6 > len(plain) {
		return nil, errors.New("truncated endpoint ports")
	}
	dtlsPort := int(binary.BigEndian.Uint16(plain[off : off+2]))
	rawPort := int(binary.BigEndian.Uint16(plain[off+2 : off+4]))
	wgPort := int(binary.BigEndian.Uint16(plain[off+4 : off+6]))
	off += 6
	password, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	bindingID, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	leaseID, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	provider, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	if off+18 > len(plain) {
		return nil, errors.New("truncated lease metadata")
	}
	streams := int(plain[off])
	quirksBits := plain[off+1]
	expiresUnix := int64(binary.BigEndian.Uint64(plain[off+2 : off+10]))
	refreshUnix := int64(binary.BigEndian.Uint64(plain[off+10 : off+18]))
	off += 18
	username, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	credential, off, err := readU8Str(plain, off)
	if err != nil {
		return nil, err
	}
	servers, off, err := readIPv4PortList(plain, off)
	if err != nil {
		return nil, err
	}
	backups, off, err := readIPv4PortList(plain, off)
	if err != nil {
		return nil, err
	}
	if off != len(plain) {
		return nil, errors.New("trailing bytes in DNS lease payload")
	}
	resp.Endpoint = &dnsLeaseEndpointJSON{
		Host:      host,
		DTLSPort:  dtlsPort,
		RawPort:   rawPort,
		WGPort:    wgPort,
		Password:  password,
		BindingID: bindingID,
	}
	resp.Lease = &dnsLeaseBodyJSON{
		LeaseID:       leaseID,
		Provider:      provider,
		Username:      username,
		Credential:    credential,
		Servers:       servers,
		BackupServers: backups,
		Streams:       streams,
		Transports:    []string{"udp", "tcp"},
		Quirks: dnsLeaseQuirksJSON{
			OmitRequestedAddressFamily: (quirksBits & dnsLeaseQuirkOmitRequestedAddressFamily) != 0,
			SendRefreshZeroOnClose:     (quirksBits & dnsLeaseQuirkSendRefreshZeroOnClose) != 0,
		},
		ExpiresAt:    time.Unix(expiresUnix, 0).UTC().Format(time.RFC3339),
		RefreshAfter: time.Unix(refreshUnix, 0).UTC().Format(time.RFC3339),
	}
	return resp, nil
}

var protectedDNSSessionEndBackoffs = []time.Duration{
	150 * time.Millisecond,
	250 * time.Millisecond,
	400 * time.Millisecond,
	600 * time.Millisecond,
	800 * time.Millisecond,
	1000 * time.Millisecond,
	1000 * time.Millisecond,
}

func isProtectedDNSSessionEnded(err error) bool {
	return err != nil && strings.Contains(err.Error(), "VPN session ended")
}

func dialProtectedDNS(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	dialOnce := func() (net.Conn, error) {
		dialer := net.Dialer{
			Timeout: timeout,
			Control: func(_, _ string, raw syscall.RawConn) error {
				androidProtectMu.RLock()
				protect := androidProtectFn
				androidProtectMu.RUnlock()
				if protect == nil {
					return nil
				}
				var perr error
				if err := raw.Control(func(fd uintptr) { perr = protect(int32(fd)) }); err != nil {
					return err
				}
				return perr
			},
		}
		return dialer.DialContext(ctx, network, address)
	}

	conn, err := dialOnce()
	if !isProtectedDNSSessionEnded(err) {
		return conn, err
	}
	// If the VPN service just invalidated its previous session (stop/restart)
	// and closeRuntime() has not cleared androidProtectFn yet, wait briefly for
	// the transition instead of failing an independent DNS RPC immediately.
	for _, wait := range protectedDNSSessionEndBackoffs {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
		conn, err = dialOnce()
		if !isProtectedDNSSessionEnded(err) {
			return conn, err
		}
	}
	return conn, err
}

func exchangeDNSWire(ctx context.Context, resolverSpec string, query *dns.Msg) (*dns.Msg, error) {
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(resolverSpec, "dot://"):
		rest := strings.TrimPrefix(resolverSpec, "dot://")
		addr, sni, _ := strings.Cut(rest, "#")
		if addr == "" {
			return nil, errors.New("empty DoT address")
		}
		if sni == "" {
			sni, _, _ = net.SplitHostPort(addr)
		}
		callCtx, cancel := context.WithTimeout(ctx, 3800*time.Millisecond)
		defer cancel()
		rawConn, err := dialProtectedDNS(callCtx, "tcp", addr, 3500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		defer rawConn.Close()
		tlsConn := tls.Client(rawConn, buildDNSTLSConfig(sni))
		if deadline, ok := callCtx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(callCtx); err != nil {
			return nil, err
		}
		return exchangeDNSTCPConn(tlsConn, wire)

	case strings.HasPrefix(resolverSpec, "tcp://"):
		addr := strings.TrimPrefix(resolverSpec, "tcp://")
		callCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		conn, err := dialProtectedDNS(callCtx, "tcp", addr, 2500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if deadline, ok := callCtx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		return exchangeDNSTCPConn(conn, wire)

	case strings.HasPrefix(resolverSpec, "udp://"):
		addr := strings.TrimPrefix(resolverSpec, "udp://")
		callCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		conn, err := dialProtectedDNS(callCtx, "udp", addr, 1500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if deadline, ok := callCtx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		if _, err := conn.Write(wire); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			return nil, err
		}
		if resp.Id != query.Id {
			return nil, errors.New("mismatched DNS transaction ID")
		}
		return resp, nil
	default:
		return nil, fmt.Errorf("unsupported resolver scheme %q", resolverSpec)
	}
}

func exchangeDNSTCPConn(conn net.Conn, wire []byte) (*dns.Msg, error) {
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf))
	if respLen < 12 || respLen > 16384 {
		return nil, fmt.Errorf("invalid DNS TCP response length %d", respLen)
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		return nil, err
	}
	return resp, nil
}

func extractCiphertextFromTXT(msg *dns.Msg) ([]byte, error) {
	for _, rr := range msg.Answer {
		if txt, ok := rr.(*dns.TXT); ok && len(txt.Txt) > 0 {
			joined := strings.Join(txt.Txt, "")
			decoded, err := base64.StdEncoding.DecodeString(joined)
			if err == nil && len(decoded) >= 9+chacha20poly1305.Overhead {
				return decoded, nil
			}
		}
	}
	return nil, errors.New("no valid TXT payload in DNS answer")
}

func extractCiphertextFromAAAA(msg *dns.Msg) ([]byte, error) {
	bySeq := make(map[byte][]byte)
	var expectedTotal byte
	for _, rr := range msg.Answer {
		aaaa, ok := rr.(*dns.AAAA)
		if !ok {
			continue
		}
		ip16 := aaaa.AAAA.To16()
		if len(ip16) != 16 {
			continue
		}
		seq, total := ip16[0], ip16[1]
		if total == 0 || seq >= total {
			continue
		}
		if expectedTotal == 0 {
			expectedTotal = total
		} else if expectedTotal != total {
			return nil, errors.New("inconsistent AAAA chunk total")
		}
		chunk := make([]byte, 14)
		copy(chunk, ip16[2:16])
		bySeq[seq] = chunk
	}
	if expectedTotal == 0 || len(bySeq) != int(expectedTotal) {
		return nil, errors.New("incomplete AAAA chunk set")
	}
	stream := make([]byte, 0, int(expectedTotal)*14)
	for seq := byte(0); seq < expectedTotal; seq++ {
		stream = append(stream, bySeq[seq]...)
	}
	if len(stream) < 2 {
		return nil, errors.New("truncated AAAA stream")
	}
	totalLen := int(binary.BigEndian.Uint16(stream[:2]))
	if totalLen < 9+chacha20poly1305.Overhead || 2+totalLen > len(stream) {
		return nil, errors.New("invalid AAAA ciphertext length")
	}
	return stream[2 : 2+totalLen], nil
}

func buildResolverChain(resolvers, systemDNS []string) []string {
	var chain []string
	seen := make(map[string]struct{})
	add := func(spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			return
		}
		if _, dup := seen[spec]; dup {
			return
		}
		seen[spec] = struct{}{}
		chain = append(chain, spec)
	}
	if len(resolvers) > 0 {
		for _, r := range resolvers {
			add(r)
		}
	} else {
		for _, r := range defaultDNSLeaseResolvers {
			add(r)
		}
	}
	for _, raw := range systemDNS {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			add(raw)
			continue
		}
		if _, _, err := net.SplitHostPort(raw); err == nil {
			add("udp://" + raw)
		} else if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
			add("udp://" + net.JoinHostPort(ip.String(), "53"))
		}
	}
	return chain
}

// plainLeaseStaggerDelay is the Happy Eyeballs stagger between non-DoT
// fallback resolvers (TCP -> UDP -> system DNS) in FetchTurnLeaseViaDNS so a
// stalled TCP resolver does not starve UDP or carrier system DNS.
var plainLeaseStaggerDelay = 300 * time.Millisecond

// raceLeaseTXT races TXT DNS lease queries across specs with stagger between
// launches, returning on the first valid response. anyTransportOK reports
// whether at least one resolver completed a DNS exchange (so AAAA fallback is
// still worthwhile).
func raceLeaseTXT(ctx context.Context, req dnsLeaseRequest, specs []string, stagger time.Duration) (string, bool, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct {
		out         string
		transportOK bool
		err         error
	}
	ch := make(chan outcome, len(specs))
	for i, spec := range specs {
		idx := i
		s := spec
		go func() {
			if idx > 0 && stagger > 0 {
				t := time.NewTimer(time.Duration(idx) * stagger)
				select {
				case <-t.C:
				case <-raceCtx.Done():
					t.Stop()
					ch <- outcome{err: raceCtx.Err()}
					return
				}
			}
			fqdn, header, key, err := encodeDNSLeaseQName(req, uint32(time.Now().Unix()))
			if err != nil {
				ch <- outcome{err: err}
				return
			}
			query := new(dns.Msg)
			query.SetQuestion(fqdn, dns.TypeTXT)
			query.RecursionDesired = true
			query.SetEdns0(1232, false)
			ans, err := exchangeDNSWire(raceCtx, s, query)
			if err != nil {
				ch <- outcome{err: err}
				return
			}
			if ans.Rcode != dns.RcodeSuccess {
				ch <- outcome{transportOK: true, err: fmt.Errorf("dns rcode %d from %s", ans.Rcode, s)}
				return
			}
			if ans.Truncated {
				ch <- outcome{transportOK: true, err: errors.New("truncated TXT response")}
				return
			}
			ciphertext, err := extractCiphertextFromTXT(ans)
			if err != nil {
				ch <- outcome{transportOK: true, err: err}
				return
			}
			decoded, err := decryptDNSLeaseResponse(ciphertext, header, key)
			if err != nil {
				ch <- outcome{transportOK: true, err: err}
				return
			}
			decoded.Resolver = s
			decoded.QType = "TXT"
			out, err := json.Marshal(decoded)
			if err != nil {
				ch <- outcome{transportOK: true, err: err}
				return
			}
			ch <- outcome{out: string(out), transportOK: true}
		}()
	}

	var lastErr error
	anyTransportOK := false
	for received := 0; received < len(specs); received++ {
		res := <-ch
		if res.transportOK {
			anyTransportOK = true
		}
		if res.err == nil && res.out != "" {
			cancel()
			return res.out, true, nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	return "", anyTransportOK, lastErr
}

// FetchTurnLeaseViaDNS performs a 1-RTT encrypted DNS Lease RPC over the
// configured resolver chain (Yandex DoT -> Yandex TCP/UDP -> system DNS) with
// TXT -> AAAA fallback, returning the decrypted JSON response.
func FetchTurnLeaseViaDNS(requestJSON string) (string, error) {
	var req dnsLeaseRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("invalid DNS lease request JSON")
	}
	timeout := 12 * time.Second
	if req.TimeoutMs >= 1000 && req.TimeoutMs <= 30000 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	chain := buildResolverChain(req.Resolvers, req.SystemDNS)
	if len(chain) == 0 {
		return "", errors.New("no DNS lease resolvers configured")
	}

	var lastErr error
	// Happy-eyeballs staggered race across leading DoT resolvers for TXT first
	// so a slow/stalled primary DoT does not burn 3.8s before trying the next.
	startIdx := 0
	dotN := leadingDoTCount(chain)
	if dotN >= 2 {
		encoded, anyTransportOK, err := raceLeaseTXT(ctx, req, chain[:dotN], dotStaggerDelay)
		if err == nil {
			return encoded, nil
		}
		if err != nil {
			lastErr = err
		}
		if !anyTransportOK {
			startIdx = dotN
		}
	}
	// If DoT failed at the transport layer (or wasn't configured) and multiple
	// plain resolvers exist (TCP, UDP, system DNS), race their TXT queries with
	// a short stagger so a stalled TCP resolver cannot starve UDP/system DNS.
	plainRaced := false
	if ctx.Err() == nil && startIdx == dotN && len(chain)-dotN >= 2 {
		plainRaced = true
		encoded, anyTransportOK, err := raceLeaseTXT(ctx, req, chain[dotN:], plainLeaseStaggerDelay)
		if err == nil {
			return encoded, nil
		}
		if err != nil {
			lastErr = err
		}
		if !anyTransportOK {
			if lastErr == nil {
				lastErr = errors.New("DNS lease lookup timed out")
			}
			return "", fmt.Errorf("DNS lease RPC failed: %w", lastErr)
		}
	}
	for idx := startIdx; idx < len(chain); idx++ {
		resolverSpec := chain[idx]
		if ctx.Err() != nil {
			break
		}
		qtypes := []uint16{dns.TypeTXT, dns.TypeAAAA}
		if (dotN >= 2 && idx < dotN) || (plainRaced && idx >= dotN) {
			qtypes = []uint16{dns.TypeAAAA}
		}
		for _, qtype := range qtypes {
			if ctx.Err() != nil {
				break
			}
			// Generate a fresh nonce for every DNS attempt so retries and TXT->AAAA
			// fallback never hit the server's nonce replay cache.
			fqdn, header, key, err := encodeDNSLeaseQName(req, uint32(time.Now().Unix()))
			if err != nil {
				return "", err
			}
			query := new(dns.Msg)
			query.SetQuestion(fqdn, qtype)
			query.RecursionDesired = true
			query.SetEdns0(1232, false)

			ans, err := exchangeDNSWire(ctx, resolverSpec, query)
			if err != nil {
				lastErr = err
				// On transport/handshake error, move immediately to the next resolver.
				break
			}
			if ans.Rcode != dns.RcodeSuccess {
				lastErr = fmt.Errorf("dns rcode %d from %s", ans.Rcode, resolverSpec)
				break
			}
			var ciphertext []byte
			if qtype == dns.TypeTXT {
				if ans.Truncated {
					lastErr = errors.New("truncated TXT response")
					continue
				}
				ciphertext, err = extractCiphertextFromTXT(ans)
			} else {
				ciphertext, err = extractCiphertextFromAAAA(ans)
			}
			if err != nil {
				lastErr = err
				continue
			}
			decoded, err := decryptDNSLeaseResponse(ciphertext, header, key)
			if err != nil {
				lastErr = err
				continue
			}
			decoded.Resolver = resolverSpec
			if qtype == dns.TypeTXT {
				decoded.QType = "TXT"
			} else {
				decoded.QType = "AAAA"
			}
			out, err := json.Marshal(decoded)
			if err != nil {
				return "", err
			}
			return string(out), nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("DNS lease lookup timed out")
	}
	return "", fmt.Errorf("DNS lease RPC failed: %w", lastErr)
}

type dnsBootstrapRequest struct {
	ShortUUID    string   `json:"short_uuid"`
	HWID         string   `json:"hwid"`
	ServerPubKey string   `json:"server_pubkey"`
	Zone         string   `json:"zone"`
	Resolvers    []string `json:"resolvers"`
	SystemDNS    []string `json:"system_dns"`
	ForceRotate  bool     `json:"force_rotate"`
	Streams      int      `json:"streams"`
	TimeoutMs    int      `json:"timeout_ms"`
}

func decodeServerX25519PubKey(encoded string) ([]byte, error) {
	clean := strings.TrimSpace(encoded)
	if clean == "" {
		return nil, errors.New("missing server_pubkey")
	}
	if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(clean, "=")); err == nil && len(raw) == 32 {
		return raw, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(clean); err == nil && len(raw) == 32 {
		return raw, nil
	}
	if raw, err := hex.DecodeString(clean); err == nil && len(raw) == 32 {
		return raw, nil
	}
	return nil, errors.New("invalid X25519 server_pubkey")
}

func encodeDNSBootstrapQName(req dnsBootstrapRequest, nowUnix uint32) (string, []byte, []byte, error) {
	zone := strings.Trim(strings.TrimSpace(strings.ToLower(req.Zone)), ".")
	shortUUID := strings.TrimSpace(req.ShortUUID)
	hwid := strings.TrimSpace(req.HWID)
	if zone == "" || len(shortUUID) == 0 || len(shortUUID) > 64 || hwid == "" {
		return "", nil, nil, errors.New("incomplete DNS bootstrap request")
	}
	serverPubBytes, err := decodeServerX25519PubKey(req.ServerPubKey)
	if err != nil {
		return "", nil, nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubBytes)
	if err != nil {
		return "", nil, nil, fmt.Errorf("invalid X25519 server_pubkey: %w", err)
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	clientPubBytes := clientPriv.PublicKey().Bytes()
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return "", nil, nil, err
	}

	salt := make([]byte, 0, 64)
	salt = append(salt, clientPubBytes...)
	salt = append(salt, serverPubBytes...)
	keyReader := hkdf.New(sha256.New, shared, salt, []byte(dnsBootstrapHKDFInfo))
	symKey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(keyReader, symKey); err != nil {
		return "", nil, nil, err
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return "", nil, nil, err
	}

	header := make([]byte, dnsBootstrapHeaderLen)
	header[0] = dnsBootstrapProtocolVersion
	copy(header[1:33], clientPubBytes)
	binary.BigEndian.PutUint32(header[33:37], nowUnix)
	hdrHash := sha256.Sum256(header)

	plain := make([]byte, 0, 1+len(shortUUID)+33+1)
	plain = append(plain, byte(len(shortUUID)))
	plain = append(plain, shortUUID...)
	if len(hwid) == 64 {
		if rawHwid, decErr := hex.DecodeString(hwid); decErr == nil && len(rawHwid) == 32 {
			plain = append(plain, 0x01)
			plain = append(plain, rawHwid...)
		} else {
			if len(hwid) > 64 {
				return "", nil, nil, errors.New("hwid too long")
			}
			plain = append(plain, 0x00, byte(len(hwid)))
			plain = append(plain, hwid...)
		}
	} else {
		if len(hwid) > 64 {
			return "", nil, nil, errors.New("hwid too long")
		}
		plain = append(plain, 0x00, byte(len(hwid)))
		plain = append(plain, hwid...)
	}

	streams := req.Streams
	if streams <= 0 {
		streams = 2
	}
	if streams > 12 {
		streams = 12
	}
	var flags byte
	if req.ForceRotate {
		flags |= 0x01
	}
	flags |= byte((streams & 0x0F) << 1)
	plain = append(plain, flags)

	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x01
	copy(nonce[1:], hdrHash[:11])

	ct := aead.Seal(nil, nonce, plain, header)
	rawPacket := make([]byte, 0, len(header)+len(ct))
	rawPacket = append(rawPacket, header...)
	rawPacket = append(rawPacket, ct...)

	b32 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawPacket))
	var labels []string
	for i := 0; i < len(b32); i += dnsLeaseMaxLabelLen {
		end := i + dnsLeaseMaxLabelLen
		if end > len(b32) {
			end = len(b32)
		}
		labels = append(labels, b32[i:end])
	}
	fqdn := strings.Join(labels, ".") + "." + zone + "."
	if len(strings.TrimSuffix(fqdn, ".")) > 253 {
		return "", nil, nil, errors.New("bootstrap DNS QNAME exceeds 253 bytes")
	}
	return fqdn, header, symKey, nil
}

func decryptDNSBootstrapResponse(ciphertext, header, symKey []byte) (*dnsLeaseResponseJSON, error) {
	if len(header) != dnsBootstrapHeaderLen {
		return nil, errors.New("invalid bootstrap header")
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return nil, err
	}
	hdrHash := sha256.Sum256(header)
	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x02
	copy(nonce[1:], hdrHash[:11])
	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, fmt.Errorf("DNS bootstrap AEAD open failed: %w", err)
	}
	return parseDNSLeaseResponsePlaintext(plain)
}

// FetchTurnBootstrapViaDNS performs a v2 X25519 1-RTT encrypted DNS Bootstrap
// RPC using only the user's subscription short_uuid, installation hwid, and
// the server's static X25519 public key. Works on clean installs behind strict
// allowlists without any pre-existing TURN lease or VpnService.
func FetchTurnBootstrapViaDNS(requestJSON string) (string, error) {
	var req dnsBootstrapRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("invalid DNS bootstrap request JSON")
	}
	timeout := 8 * time.Second
	if req.TimeoutMs >= 1000 && req.TimeoutMs <= 30000 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	chain := buildResolverChain(req.Resolvers, req.SystemDNS)
	if len(chain) == 0 {
		return "", errors.New("no DNS bootstrap resolvers configured")
	}

	var lastErr error
	for _, resolverSpec := range chain {
		if ctx.Err() != nil {
			break
		}
		for _, qtype := range []uint16{dns.TypeTXT, dns.TypeAAAA} {
			if ctx.Err() != nil {
				break
			}
			fqdn, header, symKey, err := encodeDNSBootstrapQName(req, uint32(time.Now().Unix()))
			if err != nil {
				return "", err
			}
			query := new(dns.Msg)
			query.SetQuestion(fqdn, qtype)
			query.RecursionDesired = true
			query.SetEdns0(1232, false)

			ans, err := exchangeDNSWire(ctx, resolverSpec, query)
			if err != nil {
				lastErr = err
				break
			}
			if ans.Rcode != dns.RcodeSuccess {
				lastErr = fmt.Errorf("dns rcode %d from %s", ans.Rcode, resolverSpec)
				break
			}
			var ciphertext []byte
			if qtype == dns.TypeTXT {
				if ans.Truncated {
					lastErr = errors.New("truncated TXT response")
					continue
				}
				ciphertext, err = extractCiphertextFromTXT(ans)
			} else {
				ciphertext, err = extractCiphertextFromAAAA(ans)
			}
			if err != nil {
				lastErr = err
				continue
			}
			decoded, err := decryptDNSBootstrapResponse(ciphertext, header, symKey)
			if err != nil {
				lastErr = err
				continue
			}
			decoded.Resolver = resolverSpec
			if qtype == dns.TypeTXT {
				decoded.QType = "TXT"
			} else {
				decoded.QType = "AAAA"
			}
			out, err := json.Marshal(decoded)
			if err != nil {
				return "", err
			}
			return string(out), nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("DNS bootstrap lookup timed out")
	}
	return "", fmt.Errorf("DNS bootstrap RPC failed: %w", lastErr)
}

// --- v3 Encrypted DNS Subscription Delivery ---

type dnsSubscriptionRequest struct {
	ShortUUID      string   `json:"short_uuid"`
	HWID           string   `json:"hwid"`
	OriginHost     string   `json:"origin_host"`
	Model          string   `json:"model"`
	OSVer          string   `json:"os_ver"`
	Zone           string   `json:"zone"`
	ServerPubKey   string   `json:"server_pubkey"`
	Resolvers      []string `json:"resolvers"`
	SystemDNS      []string `json:"system_dns"`
	WantTurnBroker *bool    `json:"want_turn_broker"`
	WantVLESS      *bool    `json:"want_vless"`
	AllowGzip      *bool    `json:"allow_gzip"`
	TimeoutMs      int      `json:"timeout_ms"`
}

type dnsSubscriptionResponseJSON struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers"`
	BodyBase64 string            `json:"body_base64"`
	Resolver   string            `json:"resolver,omitempty"`
	QType      string            `json:"qtype,omitempty"`
	Chunks     int               `json:"chunks"`
	ElapsedMs  int64             `json:"elapsed_ms"`
}

type dnsSubChunk0 struct {
	Status      int
	HTTPStatus  int
	Flags       byte
	TransferID  [8]byte
	TotalChunks int
	TotalLen    uint32
	RetryMs     int
	ChunkData   []byte
}

type dnsSubChunkN struct {
	Status      int
	TransferID  [8]byte
	ChunkIdx    int
	TotalChunks int
	ChunkData   []byte
}

type subTransferState struct {
	transferID  [8]byte
	symKey      []byte
	chunkSize   uint16
	hasMeta     bool
	httpStatus  int
	respFlags   byte
	totalChunks int
	totalLen    uint32
	retryMs     int
	chunks      map[int][]byte
}

type dnsTransportError struct {
	err error
}

func (e dnsTransportError) Error() string { return e.err.Error() }
func (e dnsTransportError) Unwrap() error { return e.err }

func buildDNSTLSConfig(sni string) *tls.Config {
	if dnsLeaseTLSConfigHook != nil {
		return dnsLeaseTLSConfigHook(sni)
	}
	return &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		RootCAs:    androidTLSRootPool(),
	}
}

type dnsReadResult struct {
	msg *dns.Msg
	err error
}

// dotPipelinedSession multiplexes concurrent DNS-over-TLS / TCP queries over
// one protected socket, matching responses by DNS transaction ID.
type dotPipelinedSession struct {
	conn      net.Conn
	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[uint16]chan dnsReadResult
	nextID    uint16
	closed    bool
	closeErr  error
	closeOnce sync.Once
}

func dialDNSStreamSession(ctx context.Context, resolverSpec string) (*dotPipelinedSession, error) {
	switch {
	case strings.HasPrefix(resolverSpec, "dot://"):
		rest := strings.TrimPrefix(resolverSpec, "dot://")
		addr, sni, _ := strings.Cut(rest, "#")
		if addr == "" {
			return nil, errors.New("empty DoT address")
		}
		if sni == "" {
			sni, _, _ = net.SplitHostPort(addr)
		}
		dialCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer cancel()
		rawConn, err := dialProtectedDNS(dialCtx, "tcp", addr, 3500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, buildDNSTLSConfig(sni))
		if deadline, ok := dialCtx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		_ = tlsConn.SetDeadline(time.Time{})
		return newDotPipelinedSession(tlsConn), nil

	case strings.HasPrefix(resolverSpec, "tcp://"):
		addr := strings.TrimPrefix(resolverSpec, "tcp://")
		dialCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		conn, err := dialProtectedDNS(dialCtx, "tcp", addr, 2500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		return newDotPipelinedSession(conn), nil

	default:
		return nil, fmt.Errorf("unsupported stream resolver %q", resolverSpec)
	}
}

// dotStaggerDelay is the Happy Eyeballs head start given to the primary DoT
// resolver before racing the secondary DoT resolver in parallel.
var dotStaggerDelay = 500 * time.Millisecond

// dialStaggeredDoTSessions races consecutive DoT resolvers with a short
// stagger so a stalled primary DoT endpoint does not burn the full 3.5s dial
// timeout before the backup DoT endpoint is attempted.
func dialStaggeredDoTSessions(ctx context.Context, specs []string) (*dotPipelinedSession, string, error) {
	if len(specs) == 1 {
		sess, err := dialDNSStreamSession(ctx, specs[0])
		return sess, specs[0], err
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialOutcome struct {
		sess *dotPipelinedSession
		spec string
		err  error
	}
	ch := make(chan dialOutcome, len(specs))
	for i, spec := range specs {
		idx := i
		s := spec
		go func() {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * dotStaggerDelay)
				select {
				case <-t.C:
				case <-raceCtx.Done():
					t.Stop()
					ch <- dialOutcome{spec: s, err: raceCtx.Err()}
					return
				}
			}
			sess, err := dialDNSStreamSession(raceCtx, s)
			select {
			case ch <- dialOutcome{sess: sess, spec: s, err: err}:
			default:
				if sess != nil {
					sess.close()
				}
			}
		}()
	}

	var lastErr error
	for received := 0; received < len(specs); received++ {
		res := <-ch
		if res.err == nil && res.sess != nil {
			cancel()
			go func(rem int) {
				for j := 0; j < rem; j++ {
					if late := <-ch; late.sess != nil {
						late.sess.close()
					}
				}
			}(len(specs) - received - 1)
			return res.sess, res.spec, nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	return nil, "", lastErr
}

// leadingDoTCount returns how many consecutive dot:// resolvers start chain.
func leadingDoTCount(chain []string) int {
	n := 0
	for n < len(chain) && strings.HasPrefix(chain[n], "dot://") {
		n++
	}
	return n
}

func newDotPipelinedSession(conn net.Conn) *dotPipelinedSession {
	var seed [2]byte
	_, _ = io.ReadFull(rand.Reader, seed[:])
	s := &dotPipelinedSession{
		conn:    conn,
		pending: make(map[uint16]chan dnsReadResult),
		nextID:  binary.BigEndian.Uint16(seed[:]),
	}
	go s.readLoop()
	return s
}

func (s *dotPipelinedSession) readLoop() {
	lenBuf := make([]byte, 2)
	for {
		if _, err := io.ReadFull(s.conn, lenBuf); err != nil {
			s.failAll(err)
			return
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf))
		if respLen < 12 || respLen > 65535 {
			s.failAll(fmt.Errorf("invalid DNS TCP response length %d", respLen))
			return
		}
		respBuf := make([]byte, respLen)
		if _, err := io.ReadFull(s.conn, respBuf); err != nil {
			s.failAll(err)
			return
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(respBuf); err != nil {
			continue
		}
		s.pendingMu.Lock()
		ch := s.pending[msg.Id]
		if ch != nil {
			delete(s.pending, msg.Id)
		}
		s.pendingMu.Unlock()
		if ch != nil {
			ch <- dnsReadResult{msg: msg}
		}
	}
}

func (s *dotPipelinedSession) failAll(err error) {
	s.closeOnce.Do(func() {
		if err == nil {
			err = net.ErrClosed
		}
		s.pendingMu.Lock()
		s.closed = true
		s.closeErr = err
		for id, ch := range s.pending {
			delete(s.pending, id)
			ch <- dnsReadResult{err: err}
		}
		s.pendingMu.Unlock()
		_ = s.conn.Close()
	})
}

func (s *dotPipelinedSession) close() {
	s.failAll(net.ErrClosed)
}

func (s *dotPipelinedSession) isClosed() bool {
	s.pendingMu.Lock()
	closed := s.closed
	s.pendingMu.Unlock()
	return closed
}

func (s *dotPipelinedSession) exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	ch := make(chan dnsReadResult, 1)
	s.pendingMu.Lock()
	if s.closed {
		err := s.closeErr
		s.pendingMu.Unlock()
		return nil, dnsTransportError{err: err}
	}
	var id uint16
	for attempt := 0; attempt < 65536; attempt++ {
		s.nextID++
		if s.nextID == 0 {
			s.nextID = 1
		}
		if _, busy := s.pending[s.nextID]; !busy {
			id = s.nextID
			break
		}
	}
	if id == 0 {
		s.pendingMu.Unlock()
		return nil, dnsTransportError{err: errors.New("DNS pipelined transaction ID space exhausted")}
	}
	qCopy := *query
	qCopy.Id = id
	wire, err := qCopy.Pack()
	if err != nil {
		s.pendingMu.Unlock()
		return nil, err
	}
	s.pending[id] = ch
	s.pendingMu.Unlock()

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)

	s.writeMu.Lock()
	if s.isClosed() {
		s.writeMu.Unlock()
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		return nil, dnsTransportError{err: net.ErrClosed}
	}
	writeDeadline := time.Now().Add(4000 * time.Millisecond)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(writeDeadline) {
		writeDeadline = ctxDeadline
	}
	_ = s.conn.SetWriteDeadline(writeDeadline)
	_, writeErr := s.conn.Write(frame)
	_ = s.conn.SetWriteDeadline(time.Time{})
	s.writeMu.Unlock()

	if writeErr != nil {
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		s.failAll(writeErr)
		return nil, dnsTransportError{err: writeErr}
	}

	opTimer := time.NewTimer(4500 * time.Millisecond)
	defer opTimer.Stop()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, dnsTransportError{err: res.err}
		}
		return res.msg, nil
	case <-opTimer.C:
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		s.failAll(context.DeadlineExceeded)
		return nil, dnsTransportError{err: context.DeadlineExceeded}
	case <-ctx.Done():
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		return nil, dnsTransportError{err: ctx.Err()}
	}
}

func sanitizeASCIIField(value string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 32 && c <= 126 {
			b.WriteByte(c)
		}
	}
	clean := strings.TrimSpace(b.String())
	if limit > 0 && len(clean) > limit {
		return clean[:limit]
	}
	return clean
}

func encodeDNSSubscriptionStartQName(
	req dnsSubscriptionRequest,
	chunkSize uint16,
	nowUnix uint32,
) (string, []byte, []byte, error) {
	zone := strings.Trim(strings.TrimSpace(strings.ToLower(req.Zone)), ".")
	shortUUID := strings.TrimSpace(req.ShortUUID)
	hwid := strings.TrimSpace(req.HWID)
	if zone == "" || len(shortUUID) == 0 || len(shortUUID) > 64 || hwid == "" {
		return "", nil, nil, errors.New("incomplete DNS subscription request")
	}
	serverPubBytes, err := decodeServerX25519PubKey(req.ServerPubKey)
	if err != nil {
		return "", nil, nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubBytes)
	if err != nil {
		return "", nil, nil, fmt.Errorf("invalid X25519 server_pubkey: %w", err)
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	clientPubBytes := clientPriv.PublicKey().Bytes()
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return "", nil, nil, err
	}

	salt := make([]byte, 0, 64)
	salt = append(salt, clientPubBytes...)
	salt = append(salt, serverPubBytes...)
	keyReader := hkdf.New(sha256.New, shared, salt, []byte(dnsSubHKDFInfo))
	symKey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(keyReader, symKey); err != nil {
		return "", nil, nil, err
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return "", nil, nil, err
	}

	header := make([]byte, dnsSubStartHeaderLen)
	header[0] = dnsSubProtocolVersion
	header[1] = dnsSubOpStart
	copy(header[2:34], clientPubBytes)
	binary.BigEndian.PutUint32(header[34:38], nowUnix)
	hdrHash := sha256.Sum256(header)

	wantTurn := req.WantTurnBroker == nil || *req.WantTurnBroker
	wantVLESS := req.WantVLESS == nil || *req.WantVLESS
	allowGzip := req.AllowGzip == nil || *req.AllowGzip
	var flags byte
	if wantTurn {
		flags |= dnsSubFlagWantTurnBroker
	}
	if wantVLESS {
		flags |= dnsSubFlagWantVLESS
	}
	if allowGzip {
		flags |= dnsSubFlagAllowGzip
	}

	fixed := make([]byte, 0, 1+len(shortUUID)+33+3)
	fixed = append(fixed, byte(len(shortUUID)))
	fixed = append(fixed, shortUUID...)
	if len(hwid) == 64 {
		if rawHwid, decErr := hex.DecodeString(hwid); decErr == nil && len(rawHwid) == 32 {
			fixed = append(fixed, 0x01)
			fixed = append(fixed, rawHwid...)
		} else {
			if len(hwid) > 64 {
				return "", nil, nil, errors.New("hwid too long")
			}
			fixed = append(fixed, 0x00, byte(len(hwid)))
			fixed = append(fixed, hwid...)
		}
	} else {
		if len(hwid) > 64 {
			return "", nil, nil, errors.New("hwid too long")
		}
		fixed = append(fixed, 0x00, byte(len(hwid)))
		fixed = append(fixed, hwid...)
	}
	fixed = append(fixed, flags)
	fixed = binary.BigEndian.AppendUint16(fixed, chunkSize)

	maxTotalBytes := 146
	for candidate := 146; candidate > dnsSubStartHeaderLen+16; candidate-- {
		b32Len := (candidate*8 + 4) / 5
		labelCount := (b32Len + 62) / 63
		if b32Len+labelCount+len(zone) <= 253 {
			maxTotalBytes = candidate
			break
		}
	}
	maxPlain := maxTotalBytes - dnsSubStartHeaderLen - 16
	if maxPlain > 92 {
		maxPlain = 92
	}
	rem := maxPlain - len(fixed) - 2
	if rem < 0 {
		return "", nil, nil, errors.New("subscription DNS START fields exceed QNAME budget")
	}

	originClean := strings.ToLower(sanitizeASCIIField(req.OriginHost, 64))
	if originClean == "sub.stopstars.sbs" {
		originClean = ""
	}
	if len(originClean) > rem {
		originClean = ""
	} else {
		rem -= len(originClean)
	}

	modelClean := sanitizeASCIIField(req.Model, 64)
	if len(modelClean) > rem {
		modelClean = modelClean[:rem]
	}

	plain := make([]byte, 0, len(fixed)+2+len(originClean)+len(modelClean))
	plain = append(plain, fixed...)
	plain = append(plain, byte(len(originClean)))
	plain = append(plain, originClean...)
	plain = append(plain, byte(len(modelClean)))
	plain = append(plain, modelClean...)

	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x01
	copy(nonce[1:], hdrHash[:11])

	ct := aead.Seal(nil, nonce, plain, header)
	rawPacket := make([]byte, 0, len(header)+len(ct))
	rawPacket = append(rawPacket, header...)
	rawPacket = append(rawPacket, ct...)

	b32 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawPacket))
	var labels []string
	for i := 0; i < len(b32); i += dnsLeaseMaxLabelLen {
		end := i + dnsLeaseMaxLabelLen
		if end > len(b32) {
			end = len(b32)
		}
		labels = append(labels, b32[i:end])
	}
	fqdn := strings.Join(labels, ".") + "." + zone + "."
	if len(strings.TrimSuffix(fqdn, ".")) > 253 {
		return "", nil, nil, errors.New("subscription DNS QNAME exceeds 253 bytes")
	}
	return fqdn, header, symKey, nil
}

func encodeDNSSubscriptionFetchQName(
	transferID [8]byte,
	chunkIdx uint16,
	chunkSize uint16,
	symKey []byte,
	zone string,
) (string, []byte, error) {
	normZone := strings.Trim(strings.TrimSpace(strings.ToLower(zone)), ".")
	if normZone == "" || len(symKey) != chacha20poly1305.KeySize {
		return "", nil, errors.New("invalid subscription FETCH parameters")
	}
	reqNonce := make([]byte, 4)
	if _, err := io.ReadFull(rand.Reader, reqNonce); err != nil {
		return "", nil, err
	}
	header := make([]byte, dnsSubFetchHeaderLen)
	header[0] = dnsSubProtocolVersion
	header[1] = dnsSubOpFetch
	copy(header[2:10], transferID[:])
	binary.BigEndian.PutUint16(header[10:12], chunkIdx)
	copy(header[12:16], reqNonce)

	plain := make([]byte, 3)
	binary.BigEndian.PutUint16(plain[0:2], chunkSize)
	plain[2] = 0

	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return "", nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x03
	copy(nonce[1:9], transferID[:])
	copy(nonce[9:12], reqNonce[:3])

	ct := aead.Seal(nil, nonce, plain, header)
	rawPacket := make([]byte, 0, len(header)+len(ct))
	rawPacket = append(rawPacket, header...)
	rawPacket = append(rawPacket, ct...)

	b32 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawPacket))
	var labels []string
	for i := 0; i < len(b32); i += dnsLeaseMaxLabelLen {
		end := i + dnsLeaseMaxLabelLen
		if end > len(b32) {
			end = len(b32)
		}
		labels = append(labels, b32[i:end])
	}
	fqdn := strings.Join(labels, ".") + "." + normZone + "."
	return fqdn, header, nil
}

func decryptDNSSubStartResponse(ciphertext, header, symKey []byte) (*dnsSubChunk0, error) {
	if len(header) != dnsSubStartHeaderLen {
		return nil, errors.New("invalid subscription START header")
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return nil, err
	}
	hdrHash := sha256.Sum256(header)
	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x02
	copy(nonce[1:], hdrHash[:11])
	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, fmt.Errorf("subscription START AEAD open failed: %w", err)
	}
	return parseDNSSubChunk0(plain)
}

func decryptDNSSubFetchResponse(ciphertext, header, symKey []byte, chunkIdx uint16) (*dnsSubChunk0, *dnsSubChunkN, error) {
	if len(header) != dnsSubFetchHeaderLen {
		return nil, nil, errors.New("invalid subscription FETCH header")
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	nonce[0] = 0x04
	copy(nonce[1:9], header[2:10])
	copy(nonce[9:12], header[12:15])
	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription FETCH AEAD open failed: %w", err)
	}
	if chunkIdx == 0 {
		c0, err := parseDNSSubChunk0(plain)
		return c0, nil, err
	}
	cn, err := parseDNSSubChunkN(plain)
	return nil, cn, err
}

func parseDNSSubChunk0(plain []byte) (*dnsSubChunk0, error) {
	if len(plain) < 20 {
		return nil, errors.New("subscription chunk 0 payload too short")
	}
	out := &dnsSubChunk0{
		Status:      int(plain[0]),
		HTTPStatus:  int(binary.BigEndian.Uint16(plain[1:3])),
		Flags:       plain[3],
		TotalChunks: int(binary.BigEndian.Uint16(plain[12:14])),
		TotalLen:    binary.BigEndian.Uint32(plain[14:18]),
		RetryMs:     int(binary.BigEndian.Uint16(plain[18:20])),
		ChunkData:   append([]byte(nil), plain[20:]...),
	}
	copy(out.TransferID[:], plain[4:12])
	return out, nil
}

func parseDNSSubChunkN(plain []byte) (*dnsSubChunkN, error) {
	if len(plain) < 13 {
		return nil, errors.New("subscription chunk N payload too short")
	}
	out := &dnsSubChunkN{
		Status:      int(plain[0]),
		ChunkIdx:    int(binary.BigEndian.Uint16(plain[9:11])),
		TotalChunks: int(binary.BigEndian.Uint16(plain[11:13])),
		ChunkData:   append([]byte(nil), plain[13:]...),
	}
	copy(out.TransferID[:], plain[1:9])
	return out, nil
}

func newDNSQuestionMsg(fqdn string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(fqdn, qtype)
	q.RecursionDesired = true
	q.SetEdns0(1232, false)
	return q
}

func extractSubCiphertext(ans *dns.Msg, qtype uint16) ([]byte, error) {
	if qtype == dns.TypeTXT {
		if ans.Truncated {
			return nil, errors.New("truncated TXT response")
		}
		return extractCiphertextFromTXT(ans)
	}
	return extractCiphertextFromAAAA(ans)
}

func qtypeLabel(qtype uint16) string {
	if qtype == dns.TypeTXT {
		return "TXT"
	}
	return "AAAA"
}

func sendSubQuery(ctx context.Context, resolverSpec string, sess *dotPipelinedSession, q *dns.Msg) (*dns.Msg, error) {
	if sess != nil {
		return sess.exchange(ctx, q)
	}
	ans, err := exchangeDNSWire(ctx, resolverSpec, q)
	if err != nil {
		return nil, dnsTransportError{err: err}
	}
	return ans, nil
}

func buildSubscriptionResponseJSON(state *subTransferState, resolver, qtype string, startedAt time.Time) (string, error) {
	if state.totalChunks < 1 || len(state.chunks) != state.totalChunks {
		return "", errors.New("incomplete subscription chunks")
	}
	assembled := make([]byte, 0, state.totalLen)
	for i := 0; i < state.totalChunks; i++ {
		part, ok := state.chunks[i]
		if !ok {
			return "", fmt.Errorf("missing chunk %d", i)
		}
		assembled = append(assembled, part...)
	}
	if uint32(len(assembled)) != state.totalLen {
		return "", fmt.Errorf("subscription length mismatch: got %d want %d", len(assembled), state.totalLen)
	}

	headers := map[string]string{
		"cache-control": "no-store",
	}
	if (state.respFlags & dnsSubRespFlagVipinV2) != 0 {
		headers["x-subscription-format"] = "vipin-v2"
	} else {
		headers["x-subscription-format"] = "vipin-v1"
	}
	if (state.respFlags & dnsSubRespFlagGzip) != 0 {
		headers["content-encoding"] = "gzip"
	}
	if state.httpStatus == 202 {
		retrySec := (state.retryMs + 999) / 1000
		if retrySec < 1 {
			retrySec = 5
		}
		headers["retry-after"] = fmt.Sprintf("%d", retrySec)
	}

	out := dnsSubscriptionResponseJSON{
		Status:     state.httpStatus,
		Headers:    headers,
		BodyBase64: base64.StdEncoding.EncodeToString(assembled),
		Resolver:   resolver,
		QType:      qtype,
		Chunks:     state.totalChunks,
		ElapsedMs:  time.Since(startedAt).Milliseconds(),
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// FetchSubscriptionViaDNS fetches a compressed lite vipin-v2 subscription
// bundle over encrypted DNS (DoT pipelining with TXT -> AAAA and resolver chain
// fallback), verifying ChaCha20-Poly1305 AEAD on every chunk.
func FetchSubscriptionViaDNS(requestJSON string) (string, error) {
	startedAt := time.Now()
	var req dnsSubscriptionRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("invalid DNS subscription request JSON")
	}
	timeout := 12 * time.Second
	if req.TimeoutMs >= 2000 && req.TimeoutMs <= 45000 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	chain := buildResolverChain(req.Resolvers, req.SystemDNS)
	if len(chain) == 0 {
		return "", errors.New("no DNS subscription resolvers configured")
	}

	var state *subTransferState
	var lastErr error
	var usedResolver, usedQType string

	isStreamResolver := func(spec string) bool {
		return strings.HasPrefix(spec, "dot://") || strings.HasPrefix(spec, "tcp://")
	}

	sleepCtx := func(ms int) bool {
		if ms < 50 {
			ms = 50
		}
		if ms > 2500 {
			ms = 2500
		}
		t := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-ctx.Done():
			return false
		}
	}

	dotN := leadingDoTCount(chain)
	workChain := append([]string(nil), chain...)
	racedDoT := false
	for i := 0; i < len(workChain); {
		if ctx.Err() != nil {
			break
		}
		resolverSpec := workChain[i]
		var sess *dotPipelinedSession
		if !racedDoT && i == 0 && dotN >= 2 {
			racedDoT = true
			var dialErr error
			sess, resolverSpec, dialErr = dialStaggeredDoTSessions(ctx, workChain[:dotN])
			if dialErr != nil {
				i = dotN
				lastErr = dialErr
				continue
			}
			// Keep the remaining DoT resolvers as fallbacks before non-DoT
			// resolvers in case the winner drops mid-transfer (e.g. EOF -> AAAA resume).
			next := make([]string, 0, len(workChain)-1)
			for _, spec := range workChain[:dotN] {
				if spec != resolverSpec {
					next = append(next, spec)
				}
			}
			next = append(next, workChain[dotN:]...)
			workChain = next
			i = 0
		} else {
			i++
			if isStreamResolver(resolverSpec) {
				var dialErr error
				sess, dialErr = dialDNSStreamSession(ctx, resolverSpec)
				if dialErr != nil {
					lastErr = dialErr
					continue
				}
			}
		}

		func() {
			if sess != nil {
				defer sess.close()
			}
			for qtypeIdx, qtype := range []uint16{dns.TypeTXT, dns.TypeAAAA} {
				if ctx.Err() != nil {
					return
				}
				if sess != nil && sess.isClosed() {
					return
				}

				for restartAttempt := 0; restartAttempt < 2; restartAttempt++ {
					if state == nil {
						chunkSize := uint16(dnsSubDefaultTXTChunkSize)
						if qtype == dns.TypeAAAA {
							chunkSize = dnsSubDefaultAAAAChunkSize
						}
						fqdn, header, symKey, err := encodeDNSSubscriptionStartQName(req, chunkSize, uint32(time.Now().Unix()))
						if err != nil {
							lastErr = err
							return
						}
						ans, err := sendSubQuery(ctx, resolverSpec, sess, newDNSQuestionMsg(fqdn, qtype))
						if err != nil {
							lastErr = err
							var tErr dnsTransportError
							if errors.As(err, &tErr) && (sess == nil || sess.isClosed()) {
								return
							}
							break
						}
						if ans.Rcode != dns.RcodeSuccess {
							lastErr = fmt.Errorf("dns rcode %d from %s", ans.Rcode, resolverSpec)
							break
						}
						ct, err := extractSubCiphertext(ans, qtype)
						if err != nil {
							lastErr = err
							break
						}
						c0, err := decryptDNSSubStartResponse(ct, header, symKey)
						if err != nil {
							lastErr = err
							break
						}
						switch c0.Status {
						case dnsSubStatusTooLarge:
							lastErr = errors.New("DNS subscription payload too large")
							return
						case dnsSubStatusPending:
							state = &subTransferState{
								transferID: c0.TransferID,
								symKey:     symKey,
								chunkSize:  chunkSize,
								hasMeta:    false,
								retryMs:    c0.RetryMs,
								chunks:     make(map[int][]byte),
							}
							usedResolver = resolverSpec
							usedQType = qtypeLabel(qtype)
						case dnsSubStatusOK:
							if c0.TotalChunks < 1 || c0.TotalChunks > dnsSubMaxChunks || c0.TotalLen > dnsSubMaxTransferBytes {
								lastErr = errors.New("invalid subscription metadata from DNS")
								state = nil
								break
							}
							state = &subTransferState{
								transferID:  c0.TransferID,
								symKey:      symKey,
								chunkSize:   chunkSize,
								hasMeta:     true,
								httpStatus:  c0.HTTPStatus,
								respFlags:   c0.Flags,
								totalChunks: c0.TotalChunks,
								totalLen:    c0.TotalLen,
								retryMs:     c0.RetryMs,
								chunks:      map[int][]byte{0: c0.ChunkData},
							}
							usedResolver = resolverSpec
							usedQType = qtypeLabel(qtype)
						default:
							lastErr = fmt.Errorf("DNS subscription START status=%d", c0.Status)
							break
						}
						if state == nil {
							break
						}
					}

					// Poll chunk 0 if START returned SUB_STATUS_PENDING.
					pendingPolls := 0
					transportFailed := false
					qtypeFailed := false
					expired := false
					for state != nil && !state.hasMeta && pendingPolls < 8 && ctx.Err() == nil {
						if !sleepCtx(state.retryMs) {
							return
						}
						pendingPolls++
						fq, fh, err := encodeDNSSubscriptionFetchQName(state.transferID, 0, state.chunkSize, state.symKey, req.Zone)
						if err != nil {
							lastErr = err
							return
						}
						ans, err := sendSubQuery(ctx, resolverSpec, sess, newDNSQuestionMsg(fq, qtype))
						if err != nil {
							lastErr = err
							var tErr dnsTransportError
							if errors.As(err, &tErr) && (sess == nil || sess.isClosed()) {
								transportFailed = true
							} else {
								qtypeFailed = true
							}
							break
						}
						if ans.Rcode != dns.RcodeSuccess {
							lastErr = fmt.Errorf("dns rcode %d from %s", ans.Rcode, resolverSpec)
							qtypeFailed = true
							break
						}
						ct, err := extractSubCiphertext(ans, qtype)
						if err != nil {
							lastErr = err
							qtypeFailed = true
							break
						}
						c0, _, err := decryptDNSSubFetchResponse(ct, fh, state.symKey, 0)
						if err != nil {
							lastErr = err
							qtypeFailed = true
							break
						}
						switch c0.Status {
						case dnsSubStatusPending:
							state.retryMs = c0.RetryMs
						case dnsSubStatusExpired:
							state = nil
							expired = true
						case dnsSubStatusTooLarge:
							lastErr = errors.New("DNS subscription payload too large")
							return
						case dnsSubStatusOK:
							if c0.TotalChunks < 1 || c0.TotalChunks > dnsSubMaxChunks || c0.TotalLen > dnsSubMaxTransferBytes {
								lastErr = errors.New("invalid subscription chunk 0 metadata")
								state = nil
								qtypeFailed = true
								break
							}
							state.hasMeta = true
							state.httpStatus = c0.HTTPStatus
							state.respFlags = c0.Flags
							state.totalChunks = c0.TotalChunks
							state.totalLen = c0.TotalLen
							state.retryMs = c0.RetryMs
							state.chunks[0] = c0.ChunkData
							usedResolver = resolverSpec
							usedQType = qtypeLabel(qtype)
						default:
							lastErr = fmt.Errorf("DNS subscription FETCH(0) status=%d", c0.Status)
							qtypeFailed = true
						}
						if qtypeFailed || expired {
							break
						}
					}
					if transportFailed {
						return
					}
					if expired {
						continue
					}
					if state == nil || !state.hasMeta || qtypeFailed {
						if state != nil && !state.hasMeta && pendingPolls >= 8 {
							lastErr = errors.New("DNS subscription pending timeout")
						}
						break
					}

					// Fetch remaining missing chunks in pipelined batches of up to 4.
					for len(state.chunks) < state.totalChunks && ctx.Err() == nil {
						var missing []int
						for i := 0; i < state.totalChunks; i++ {
							if _, ok := state.chunks[i]; !ok {
								missing = append(missing, i)
							}
						}
						if len(missing) == 0 {
							break
						}
						if len(missing) > dnsSubMaxPipeline {
							missing = missing[:dnsSubMaxPipeline]
						}

						type chunkResult struct {
							idx       int
							data      []byte
							status    int
							err       error
							transport bool
						}
						results := make([]chunkResult, len(missing))
						var wg sync.WaitGroup
						for pos, chunkIdx := range missing {
							wg.Add(1)
							go func(p, idx int) {
								defer wg.Done()
								fq, fh, ferr := encodeDNSSubscriptionFetchQName(state.transferID, uint16(idx), state.chunkSize, state.symKey, req.Zone)
								if ferr != nil {
									results[p] = chunkResult{idx: idx, err: ferr}
									return
								}
								ans, qerr := sendSubQuery(ctx, resolverSpec, sess, newDNSQuestionMsg(fq, qtype))
								if qerr != nil {
									var tErr dnsTransportError
									results[p] = chunkResult{idx: idx, err: qerr, transport: errors.As(qerr, &tErr)}
									return
								}
								if ans.Rcode != dns.RcodeSuccess {
									results[p] = chunkResult{idx: idx, err: fmt.Errorf("dns rcode %d from %s", ans.Rcode, resolverSpec)}
									return
								}
								ct, xerr := extractSubCiphertext(ans, qtype)
								if xerr != nil {
									results[p] = chunkResult{idx: idx, err: xerr}
									return
								}
								c0, cn, derr := decryptDNSSubFetchResponse(ct, fh, state.symKey, uint16(idx))
								if derr != nil {
									results[p] = chunkResult{idx: idx, err: derr}
									return
								}
								if idx == 0 {
									results[p] = chunkResult{idx: idx, status: c0.Status, data: c0.ChunkData}
								} else {
									if cn.ChunkIdx != idx {
										results[p] = chunkResult{idx: idx, err: fmt.Errorf("mismatched chunk index %d != %d", cn.ChunkIdx, idx)}
										return
									}
									results[p] = chunkResult{idx: idx, status: cn.Status, data: cn.ChunkData}
								}
							}(pos, chunkIdx)
						}
						wg.Wait()

						batchTransportErr := false
						batchQTypeErr := false
						batchExpired := false
						var fatalErr error
						for _, res := range results {
							if res.err != nil {
								lastErr = res.err
								if res.transport {
									batchTransportErr = true
								} else {
									batchQTypeErr = true
								}
								continue
							}
							switch res.status {
							case dnsSubStatusOK:
								state.chunks[res.idx] = res.data
								usedResolver = resolverSpec
								usedQType = qtypeLabel(qtype)
							case dnsSubStatusExpired:
								batchExpired = true
							case dnsSubStatusTooLarge:
								fatalErr = errors.New("DNS subscription payload too large")
							default:
								lastErr = fmt.Errorf("DNS subscription chunk %d status=%d", res.idx, res.status)
								batchQTypeErr = true
							}
						}
						if fatalErr != nil {
							lastErr = fatalErr
							return
						}
						if batchExpired {
							state = nil
							expired = true
							break
						}
						if batchTransportErr && (sess == nil || sess.isClosed()) {
							return
						}
						if batchQTypeErr || batchTransportErr {
							qtypeFailed = true
							break
						}
					}

					if expired {
						continue
					}
					if state != nil && state.hasMeta && len(state.chunks) == state.totalChunks {
						return
					}
					if qtypeFailed && qtypeIdx == 1 && state != nil && restartAttempt == 0 {
						// Last-resort clean restart on AAAA if a mid-transfer state cannot be completed on this resolver.
						state = nil
						continue
					}
					break
				}
			}
		}()

		if state != nil && state.hasMeta && len(state.chunks) == state.totalChunks {
			return buildSubscriptionResponseJSON(state, usedResolver, usedQType, startedAt)
		}
		if lastErr != nil && lastErr.Error() == "DNS subscription payload too large" {
			return "", fmt.Errorf("DNS subscription RPC failed: %w", lastErr)
		}
	}

	if lastErr == nil {
		lastErr = errors.New("DNS subscription lookup timed out")
	}
	return "", fmt.Errorf("DNS subscription RPC failed: %w", lastErr)
}
