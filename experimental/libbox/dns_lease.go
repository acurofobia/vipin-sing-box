package libbox

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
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
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	dnsLeaseProtocolVersion     = 1
	dnsBootstrapProtocolVersion = 2
	dnsLeaseHKDFInfo            = "vipin-dns-lease-v1"
	dnsBootstrapHKDFInfo        = "vipin-dns-bootstrap-v2"
	dnsLeaseHeaderLen           = 16
	dnsBootstrapHeaderLen       = 37
	dnsLeaseMaxLabelLen         = 63

	dnsLeaseStatusOK                     = 0
	dnsLeaseStatusDeviceRevoked          = 1
	dnsLeaseStatusDeviceLimitReached     = 2
	dnsLeaseStatusNotAllowed             = 3
	dnsLeaseStatusBypassTariffRequired   = 4
	dnsLeaseStatusBindingNotReady        = 5
	dnsLeaseStatusTemporarilyUnavailable = 6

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
	if streams > 8 {
		streams = 8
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

func dialProtectedDNS(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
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
		callCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		rawConn, err := dialProtectedDNS(callCtx, "tcp", addr, 2500*time.Millisecond)
		if err != nil {
			return nil, err
		}
		defer rawConn.Close()
		var tlsCfg *tls.Config
		if dnsLeaseTLSConfigHook != nil {
			tlsCfg = dnsLeaseTLSConfigHook(sni)
		} else {
			tlsCfg = &tls.Config{
				ServerName: sni,
				MinVersion: tls.VersionTLS12,
			}
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if deadline, ok := callCtx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(callCtx); err != nil {
			return nil, err
		}
		return exchangeDNSTCPConn(tlsConn, wire)

	case strings.HasPrefix(resolverSpec, "tcp://"):
		addr := strings.TrimPrefix(resolverSpec, "tcp://")
		callCtx, cancel := context.WithTimeout(ctx, 2000*time.Millisecond)
		defer cancel()
		conn, err := dialProtectedDNS(callCtx, "tcp", addr, 2000*time.Millisecond)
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

// FetchTurnLeaseViaDNS performs a 1-RTT encrypted DNS Lease RPC over the
// configured resolver chain (Yandex DoT -> Yandex TCP/UDP -> system DNS) with
// TXT -> AAAA fallback, returning the decrypted JSON response.
func FetchTurnLeaseViaDNS(requestJSON string) (string, error) {
	var req dnsLeaseRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("invalid DNS lease request JSON")
	}
	timeout := 8 * time.Second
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
	for _, resolverSpec := range chain {
		if ctx.Err() != nil {
			break
		}
		for _, qtype := range []uint16{dns.TypeTXT, dns.TypeAAAA} {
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
	if streams > 8 {
		streams = 8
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
