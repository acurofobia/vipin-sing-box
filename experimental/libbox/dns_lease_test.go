package libbox

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func packU8Str(s string) []byte {
	b := []byte(s)
	return append([]byte{byte(len(b))}, b...)
}

func packIPv4PortList(addrs []string) []byte {
	out := []byte{byte(len(addrs))}
	for _, a := range addrs {
		host, portStr, _ := net.SplitHostPort(a)
		ip := net.ParseIP(host).To4()
		var port uint16
		_, _ = fmt.Sscanf(portStr, "%d", &port)
		out = append(out, ip...)
		out = binary.BigEndian.AppendUint16(out, port)
	}
	return out
}

func buildMockLeasePayload(status byte, revision uint64) []byte {
	payload := make([]byte, 0, 260)
	payload = append(payload, status)
	payload = binary.BigEndian.AppendUint64(payload, revision)
	if status == dnsLeaseStatusOK {
		payload = append(payload, packU8Str("wd2.stopstars.sbs")...)
		payload = binary.BigEndian.AppendUint16(payload, 56000)
		payload = binary.BigEndian.AppendUint16(payload, 56003)
		payload = binary.BigEndian.AppendUint16(payload, 56001)
		payload = append(payload, packU8Str("node-pass-123")...)
		payload = append(payload, packU8Str("binding-uuid-1")...)
		payload = append(payload, packU8Str("lease-uuid-1")...)
		payload = append(payload, packU8Str("max")...)
		payload = append(payload, 2, dnsLeaseQuirkOmitRequestedAddressFamily|dnsLeaseQuirkSendRefreshZeroOnClose)
		payload = binary.BigEndian.AppendUint64(payload, uint64(time.Now().Add(6*time.Hour).Unix()))
		payload = binary.BigEndian.AppendUint64(payload, uint64(time.Now().Add(3*time.Hour).Unix()))
		payload = append(payload, packU8Str("1796245000:111222")...)
		payload = append(payload, packU8Str("turn-cred-secret")...)
		payload = append(payload, packIPv4PortList([]string{"155.212.193.10:19302", "155.212.197.11:19302"})...)
		payload = append(payload, packIPv4PortList([]string{"155.212.205.12:19302"})...)
	}
	return payload
}

func buildTestEncryptedLeaseResponse(t *testing.T, qname, zone, token string, status byte, revision uint64) []byte {
	t.Helper()
	norm := strings.TrimSuffix(strings.ToLower(qname), ".")
	prefix := strings.TrimSuffix(norm, "."+zone)
	joined := strings.ToUpper(strings.ReplaceAll(prefix, ".", ""))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(joined)
	if err != nil {
		t.Fatalf("base32 decode qname: %v", err)
	}
	header := raw[:dnsLeaseHeaderLen]
	key, err := deriveDNSLeaseKey(token)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("aead: %v", err)
	}
	reqNonce := make([]byte, chacha20poly1305.NonceSize)
	reqNonce[0] = 0x01
	copy(reqNonce[1:], header[5:16])
	if _, err := aead.Open(nil, reqNonce, raw[dnsLeaseHeaderLen:], header); err != nil {
		t.Fatalf("request AEAD verify failed: %v", err)
	}

	payload := buildMockLeasePayload(status, revision)

	respNonce := make([]byte, chacha20poly1305.NonceSize)
	respNonce[0] = 0x02
	copy(respNonce[1:], header[5:16])
	return aead.Seal(nil, respNonce, payload, header)
}

func makeSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return cert, pool
}

func TestFetchTurnLeaseViaDNSDotTXTAndAAAAFallback(t *testing.T) {
	const zone = "l.stopstars.sbs"
	const token = "test-lease-token-for-dns-rpc-001"

	// 1. Start a mock DoT server that answers TXT queries
	cert, pool := makeSelfSignedCert(t, "common.dot.dns.yandex.net")
	prevHook := dnsLeaseTLSConfigHook
	dnsLeaseTLSConfigHook = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	defer func() { dnsLeaseTLSConfigHook = prevHook }()

	dotLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("dot listen: %v", err)
	}
	defer dotLn.Close()

	go func() {
		for {
			c, aerr := dotLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, lenBuf); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(lenBuf)
				buf := make([]byte, n)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				req := new(dns.Msg)
				if err := req.Unpack(buf); err != nil || len(req.Question) == 0 {
					return
				}
				ct := buildTestEncryptedLeaseResponse(t, req.Question[0].Name, zone, token, dnsLeaseStatusOK, 7)
				b64 := base64.StdEncoding.EncodeToString(ct)
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Authoritative = true
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
					Txt: []string{b64[:len(b64)/2], b64[len(b64)/2:]},
				})
				wire, _ := resp.Pack()
				frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
				_, _ = conn.Write(append(frame, wire...))
			}(c)
		}
	}()

	reqPayload, _ := json.Marshal(dnsLeaseRequest{
		UID:           42,
		LeaseToken:    token,
		HWID:          "ANDROIDHWID999999",
		Zone:          zone,
		Resolvers:     []string{fmt.Sprintf("dot://%s#common.dot.dns.yandex.net", dotLn.Addr().String())},
		Streams:       2,
		FailedServers: []string{"155.212.207.99:19302"},
		TimeoutMs:     5000,
	})
	rawOut, err := FetchTurnLeaseViaDNS(string(reqPayload))
	if err != nil {
		t.Fatalf("FetchTurnLeaseViaDNS (DoT TXT) failed: %v", err)
	}
	var out dnsLeaseResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if out.Status != dnsLeaseStatusOK || out.QType != "TXT" || out.DeviceAccessRevision != 7 {
		t.Fatalf("unexpected DoT TXT result: %+v", out)
	}
	if out.Endpoint == nil || out.Endpoint.Host != "wd2.stopstars.sbs" || out.Lease == nil || len(out.Lease.Servers) != 2 {
		t.Fatalf("unexpected endpoint/lease: %+v %+v", out.Endpoint, out.Lease)
	}

	// 2. Start a mock UDP server that returns empty TXT (forcing AAAA fallback) and AAAA chunks for device_revoked
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Authoritative = true
			if req.Question[0].Qtype == dns.TypeAAAA {
				ct := buildTestEncryptedLeaseResponse(t, req.Question[0].Name, zone, token, dnsLeaseStatusDeviceRevoked, 19)
				stream := binary.BigEndian.AppendUint16(nil, uint16(len(ct)))
				stream = append(stream, ct...)
				total := byte((len(stream) + 13) / 14)
				for seq := byte(0); seq < total; seq++ {
					ip := make(net.IP, 16)
					ip[0] = seq
					ip[1] = total
					start := int(seq) * 14
					end := start + 14
					if end > len(stream) {
						end = len(stream)
					}
					copy(ip[2:], stream[start:end])
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 0},
						AAAA: ip,
					})
				}
			}
			wire, _ := resp.Pack()
			_, _ = udpConn.WriteTo(wire, from)
		}
	}()

	reqAAAA, _ := json.Marshal(dnsLeaseRequest{
		UID:        42,
		LeaseToken: token,
		HWID:       "ANDROIDHWID999999",
		Zone:       zone,
		Resolvers:  []string{"udp://" + udpConn.LocalAddr().String()},
		TimeoutMs:  5000,
	})
	rawRev, err := FetchTurnLeaseViaDNS(string(reqAAAA))
	if err != nil {
		t.Fatalf("FetchTurnLeaseViaDNS (UDP AAAA fallback) failed: %v", err)
	}
	var outRev dnsLeaseResponseJSON
	if err := json.Unmarshal([]byte(rawRev), &outRev); err != nil {
		t.Fatalf("unmarshal revoked response: %v", err)
	}
	if outRev.Status != dnsLeaseStatusDeviceRevoked || outRev.StatusCode != "device_revoked" || outRev.QType != "AAAA" || outRev.DeviceAccessRevision != 19 {
		t.Fatalf("unexpected AAAA revoked result: %+v", outRev)
	}
}

func TestFetchTurnBootstrapViaDNSX25519(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519: %v", err)
	}
	serverPubBytes := serverPriv.PublicKey().Bytes()
	serverPubB64 := base64.RawURLEncoding.EncodeToString(serverPubBytes)
	zone := "l.stopstars.sbs"

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var req dns.Msg
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			qname := strings.TrimSuffix(strings.ToLower(req.Question[0].Name), ".")
			prefix := strings.TrimSuffix(qname, "."+zone)
			joined := strings.ToUpper(strings.ReplaceAll(prefix, ".", ""))
			raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(joined)
			if err != nil || len(raw) < dnsBootstrapHeaderLen+16 || raw[0] != dnsBootstrapProtocolVersion {
				continue
			}
			header := raw[:dnsBootstrapHeaderLen]
			clientPub, err := ecdh.X25519().NewPublicKey(header[1:33])
			if err != nil {
				continue
			}
			shared, err := serverPriv.ECDH(clientPub)
			if err != nil {
				continue
			}
			salt := append(append([]byte(nil), header[1:33]...), serverPubBytes...)
			symKey := make([]byte, chacha20poly1305.KeySize)
			_, _ = io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(dnsBootstrapHKDFInfo)), symKey)
			aead, _ := chacha20poly1305.New(symKey)
			hdrHash := sha256.Sum256(header)
			reqNonce := append([]byte{0x01}, hdrHash[:11]...)
			plain, err := aead.Open(nil, reqNonce, raw[dnsBootstrapHeaderLen:], header)
			if err != nil {
				continue
			}
			if int(plain[0]) != len("subkey123456") || string(plain[1:1+int(plain[0])]) != "subkey123456" {
				continue
			}

			respPlain := buildMockLeasePayload(dnsLeaseStatusOK, 11)
			respNonce := append([]byte{0x02}, hdrHash[:11]...)
			ct := aead.Seal(nil, respNonce, respPlain, header)
			b64 := base64.StdEncoding.EncodeToString(ct)
			var chunks []string
			for i := 0; i < len(b64); i += 180 {
				end := i + 180
				if end > len(b64) {
					end = len(b64)
				}
				chunks = append(chunks, b64[i:end])
			}
			resp := new(dns.Msg)
			resp.SetReply(&req)
			resp.Authoritative = true
			resp.Answer = []dns.RR{
				&dns.TXT{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
					Txt: chunks,
				},
			}
			wire, _ := resp.Pack()
			_, _ = udpConn.WriteTo(wire, from)
		}
	}()

	reqJSON, _ := json.Marshal(dnsBootstrapRequest{
		ShortUUID:    "subkey123456",
		HWID:         strings.Repeat("ab", 32),
		ServerPubKey: serverPubB64,
		Zone:         zone,
		Resolvers:    []string{"udp://" + udpConn.LocalAddr().String()},
		Streams:      2,
		TimeoutMs:    5000,
	})
	rawOut, err := FetchTurnBootstrapViaDNS(string(reqJSON))
	if err != nil {
		t.Fatalf("FetchTurnBootstrapViaDNS failed: %v", err)
	}
	var out dnsLeaseResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &out); err != nil {
		t.Fatalf("unmarshal bootstrap response: %v", err)
	}
	if out.Status != dnsLeaseStatusOK || out.DeviceAccessRevision != 11 || out.Endpoint == nil || out.Lease == nil {
		t.Fatalf("unexpected bootstrap output: %+v", out)
	}
	if out.Endpoint.Host != "wd2.stopstars.sbs" || len(out.Lease.Servers) != 2 {
		t.Fatalf("unexpected endpoint/lease: %+v %+v", out.Endpoint, out.Lease)
	}
}

type mockSubV3Server struct {
	zone          string
	serverPriv    *ecdh.PrivateKey
	serverPub     []byte
	body          []byte
	chunkSize     int
	totalChunks   int
	transferID    [8]byte
	pendingOnce   bool
	pendingServed atomic.Bool
	corruptTXTFn  func(op byte, chunkIdx int) bool
	dropAfterFn   func(op byte, chunkIdx int) bool

	mu          sync.Mutex
	symKey      []byte
	startCount  atomic.Int32
	fetchCounts map[int]int
	acceptCount atomic.Int32
}

func newMockSubV3Server(t *testing.T, body []byte, chunkSize int) *mockSubV3Server {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519 gen: %v", err)
	}
	var tid [8]byte
	_, _ = io.ReadFull(rand.Reader, tid[:])
	total := (len(body) + chunkSize - 1) / chunkSize
	if total < 1 {
		total = 1
	}
	return &mockSubV3Server{
		zone:        "l.stopstars.sbs",
		serverPriv:  priv,
		serverPub:   priv.PublicKey().Bytes(),
		body:        body,
		chunkSize:   chunkSize,
		totalChunks: total,
		transferID:  tid,
		fetchCounts: make(map[int]int),
	}
}

func (m *mockSubV3Server) buildChunkPayload(status byte, chunkIdx int) []byte {
	start := chunkIdx * m.chunkSize
	end := start + m.chunkSize
	if end > len(m.body) {
		end = len(m.body)
	}
	var chunkData []byte
	if status == dnsSubStatusOK && start < len(m.body) {
		chunkData = m.body[start:end]
	}
	if chunkIdx == 0 {
		out := make([]byte, 20+len(chunkData))
		out[0] = status
		binary.BigEndian.PutUint16(out[1:3], 200)
		out[3] = dnsSubRespFlagGzip | dnsSubRespFlagVipinV2
		copy(out[4:12], m.transferID[:])
		if status == dnsSubStatusOK {
			binary.BigEndian.PutUint16(out[12:14], uint16(m.totalChunks))
			binary.BigEndian.PutUint32(out[14:18], uint32(len(m.body)))
		}
		if status == dnsSubStatusPending {
			binary.BigEndian.PutUint16(out[18:20], 80)
		}
		copy(out[20:], chunkData)
		return out
	}
	out := make([]byte, 13+len(chunkData))
	out[0] = status
	copy(out[1:9], m.transferID[:])
	binary.BigEndian.PutUint16(out[9:11], uint16(chunkIdx))
	binary.BigEndian.PutUint16(out[11:13], uint16(m.totalChunks))
	copy(out[13:], chunkData)
	return out
}

func (m *mockSubV3Server) handleDNS(req *dns.Msg) (resp *dns.Msg, dropConn bool) {
	if len(req.Question) == 0 {
		return nil, false
	}
	q := req.Question[0]
	norm := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	prefix := strings.TrimSuffix(norm, "."+m.zone)
	joined := strings.ToUpper(strings.ReplaceAll(prefix, ".", ""))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(joined)
	if err != nil || len(raw) < 2 || raw[0] != dnsSubProtocolVersion {
		return nil, false
	}
	op := raw[1]
	var ciphertext []byte
	var chunkIdx int

	if op == dnsSubOpStart && len(raw) >= dnsSubStartHeaderLen+16 {
		m.startCount.Add(1)
		header := raw[:dnsSubStartHeaderLen]
		clientPub, err := ecdh.X25519().NewPublicKey(header[2:34])
		if err != nil {
			return nil, false
		}
		shared, err := m.serverPriv.ECDH(clientPub)
		if err != nil {
			return nil, false
		}
		salt := append(append([]byte(nil), header[2:34]...), m.serverPub...)
		symKey := make([]byte, chacha20poly1305.KeySize)
		_, _ = io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(dnsSubHKDFInfo)), symKey)
		aead, _ := chacha20poly1305.New(symKey)
		hdrHash := sha256.Sum256(header)
		reqNonce := append([]byte{0x01}, hdrHash[:11]...)
		if _, err := aead.Open(nil, reqNonce, raw[dnsSubStartHeaderLen:], header); err != nil {
			return nil, false
		}
		m.mu.Lock()
		m.symKey = symKey
		m.mu.Unlock()

		status := byte(dnsSubStatusOK)
		if m.pendingOnce && m.pendingServed.CompareAndSwap(false, true) {
			status = dnsSubStatusPending
		}
		plainResp := m.buildChunkPayload(status, 0)
		respNonce := append([]byte{0x02}, hdrHash[:11]...)
		ciphertext = aead.Seal(nil, respNonce, plainResp, header)
	} else if op == dnsSubOpFetch && len(raw) == dnsSubFetchHeaderLen+3+16 {
		header := raw[:dnsSubFetchHeaderLen]
		chunkIdx = int(binary.BigEndian.Uint16(header[10:12]))
		m.mu.Lock()
		symKey := m.symKey
		m.fetchCounts[chunkIdx]++
		m.mu.Unlock()
		if len(symKey) != 32 {
			return nil, false
		}
		aead, _ := chacha20poly1305.New(symKey)
		reqNonce := make([]byte, 12)
		reqNonce[0] = 0x03
		copy(reqNonce[1:9], header[2:10])
		copy(reqNonce[9:12], header[12:15])
		if _, err := aead.Open(nil, reqNonce, raw[dnsSubFetchHeaderLen:], header); err != nil {
			return nil, false
		}
		plainResp := m.buildChunkPayload(dnsSubStatusOK, chunkIdx)
		respNonce := make([]byte, 12)
		respNonce[0] = 0x04
		copy(respNonce[1:9], header[2:10])
		copy(respNonce[9:12], header[12:15])
		ciphertext = aead.Seal(nil, respNonce, plainResp, header)
	} else {
		return nil, false
	}

	if m.dropAfterFn != nil && m.dropAfterFn(op, chunkIdx) {
		return nil, true
	}

	out := new(dns.Msg)
	out.SetReply(req)
	out.Authoritative = true
	if q.Qtype == dns.TypeTXT {
		if m.corruptTXTFn != nil && m.corruptTXTFn(op, chunkIdx) {
			out.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
				Txt: []string{"not-valid-cipher"},
			}}
			return out, false
		}
		b64 := base64.StdEncoding.EncodeToString(ciphertext)
		var pieces []string
		for i := 0; i < len(b64); i += 200 {
			end := i + 200
			if end > len(b64) {
				end = len(b64)
			}
			pieces = append(pieces, b64[i:end])
		}
		out.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
			Txt: pieces,
		}}
		return out, false
	}
	if q.Qtype == dns.TypeAAAA {
		stream := binary.BigEndian.AppendUint16(nil, uint16(len(ciphertext)))
		stream = append(stream, ciphertext...)
		total := byte((len(stream) + 13) / 14)
		for seq := byte(0); seq < total; seq++ {
			ip := make(net.IP, 16)
			ip[0] = seq
			ip[1] = total
			start := int(seq) * 14
			end := start + 14
			if end > len(stream) {
				end = len(stream)
			}
			copy(ip[2:], stream[start:end])
			out.Answer = append(out.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 0},
				AAAA: ip,
			})
		}
		return out, false
	}
	return out, false
}

func (m *mockSubV3Server) serveDoT(t *testing.T, ln net.Listener) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.acceptCount.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				var writeMu sync.Mutex
				lenBuf := make([]byte, 2)
				for {
					if _, err := io.ReadFull(conn, lenBuf); err != nil {
						return
					}
					n := binary.BigEndian.Uint16(lenBuf)
					buf := make([]byte, n)
					if _, err := io.ReadFull(conn, buf); err != nil {
						return
					}
					req := new(dns.Msg)
					if err := req.Unpack(buf); err != nil {
						return
					}
					resp, drop := m.handleDNS(req)
					if drop {
						return
					}
					if resp == nil {
						continue
					}
					wire, _ := resp.Pack()
					frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
					writeMu.Lock()
					_, werr := conn.Write(append(frame, wire...))
					writeMu.Unlock()
					if werr != nil {
						return
					}
				}
			}(c)
		}
	}()
}

func makeGzippedTestBundle(t *testing.T, sizeHint int) []byte {
	t.Helper()
	doc := map[string]any{
		"ui": map[string]any{
			"schemaVersion": 1,
			"blocks":        []any{},
			"pages":         []any{},
			"pad":           strings.Repeat("VipinDNSv3-", sizeHint/10),
		},
		"vless":       nil,
		"turn_bypass": nil,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestFetchSubscriptionViaDNSMultichunkDoTPipelining(t *testing.T) {
	// Ensure >= 5 chunks (each 640B) using low-entropy-resistant random hex padding inside gzip.
	noise := make([]byte, 2400)
	_, _ = io.ReadFull(rand.Reader, noise)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = fmt.Fprintf(gz, `{"ui":{"schemaVersion":1,"blocks":[],"pages":[],"pad":"%x"},"vless":null}`, noise)
	_ = gz.Close()
	gzBody := buf.Bytes()
	if len(gzBody) < 4*640 {
		t.Fatalf("expected >= 4 chunks of 640B, got gzip size=%d", len(gzBody))
	}

	mock := newMockSubV3Server(t, gzBody, dnsSubDefaultTXTChunkSize)
	cert, pool := makeSelfSignedCert(t, "common.dot.dns.yandex.net")
	prevHook := dnsLeaseTLSConfigHook
	dnsLeaseTLSConfigHook = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	defer func() { dnsLeaseTLSConfigHook = prevHook }()

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	mock.serveDoT(t, ln)

	reqJSON, _ := json.Marshal(dnsSubscriptionRequest{
		ShortUUID:    "subKeyFree01",
		HWID:         strings.Repeat("ab", 32),
		OriginHost:   "sub.stopstars.sbs",
		Model:        "Pixel 8",
		Zone:         "l.stopstars.sbs",
		ServerPubKey: base64.RawURLEncoding.EncodeToString(mock.serverPub),
		Resolvers:    []string{fmt.Sprintf("dot://%s#common.dot.dns.yandex.net", ln.Addr().String())},
		TimeoutMs:    8000,
	})
	rawOut, err := FetchSubscriptionViaDNS(string(reqJSON))
	if err != nil {
		t.Fatalf("FetchSubscriptionViaDNS failed: %v", err)
	}
	var resp dnsSubscriptionResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Status != 200 || resp.Chunks != mock.totalChunks || resp.QType != "TXT" {
		t.Fatalf("unexpected response metadata: %+v (want chunks=%d)", resp, mock.totalChunks)
	}
	if resp.Headers["content-encoding"] != "gzip" || resp.Headers["x-subscription-format"] != "vipin-v2" {
		t.Fatalf("unexpected headers: %+v", resp.Headers)
	}
	if got := mock.acceptCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 DoT TLS connection for pipelined multi-chunk fetch, got %d", got)
	}
	gotBytes, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil || !bytes.Equal(gotBytes, gzBody) {
		t.Fatalf("assembled payload mismatch: err=%v len=%d want=%d", err, len(gotBytes), len(gzBody))
	}
}

func TestFetchSubscriptionViaDNSPendingThenFetchChunk0(t *testing.T) {
	noise := make([]byte, 1400)
	_, _ = io.ReadFull(rand.Reader, noise)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = fmt.Fprintf(gz, `{"ui":{"schemaVersion":1,"blocks":[],"pages":[],"pad":"%x"},"vless":null}`, noise)
	_ = gz.Close()
	gzBody := buf.Bytes()

	mock := newMockSubV3Server(t, gzBody, dnsSubDefaultTXTChunkSize)
	mock.pendingOnce = true

	cert, pool := makeSelfSignedCert(t, "common.dot.dns.yandex.net")
	prevHook := dnsLeaseTLSConfigHook
	dnsLeaseTLSConfigHook = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	defer func() { dnsLeaseTLSConfigHook = prevHook }()

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	mock.serveDoT(t, ln)

	reqJSON, _ := json.Marshal(dnsSubscriptionRequest{
		ShortUUID:    "subKeyPending1",
		HWID:         strings.Repeat("cd", 32),
		Zone:         "l.stopstars.sbs",
		ServerPubKey: base64.RawURLEncoding.EncodeToString(mock.serverPub),
		Resolvers:    []string{fmt.Sprintf("dot://%s#common.dot.dns.yandex.net", ln.Addr().String())},
		TimeoutMs:    8000,
	})
	rawOut, err := FetchSubscriptionViaDNS(string(reqJSON))
	if err != nil {
		t.Fatalf("FetchSubscriptionViaDNS (pending) failed: %v", err)
	}
	var resp dnsSubscriptionResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Status != 200 || resp.Chunks != mock.totalChunks {
		t.Fatalf("unexpected pending response: %+v", resp)
	}
	if mock.startCount.Load() != 1 {
		t.Fatalf("expected 1 START call, got %d", mock.startCount.Load())
	}
	mock.mu.Lock()
	c0Fetches := mock.fetchCounts[0]
	mock.mu.Unlock()
	if c0Fetches != 1 {
		t.Fatalf("expected 1 FETCH(0) call after pending, got %d", c0Fetches)
	}
	gotBytes, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if !bytes.Equal(gotBytes, gzBody) {
		t.Fatalf("assembled bytes mismatch after pending")
	}
}

func TestFetchSubscriptionViaDNSFallbackResumesMissingChunksViaAAAA(t *testing.T) {
	noise := make([]byte, 3200)
	_, _ = io.ReadFull(rand.Reader, noise)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = fmt.Fprintf(gz, `{"ui":{"schemaVersion":1,"blocks":[],"pages":[],"pad":"%x"},"vless":null}`, noise)
	_ = gz.Close()
	gzBody := buf.Bytes()

	mock := newMockSubV3Server(t, gzBody, dnsSubDefaultTXTChunkSize)
	if mock.totalChunks < 6 {
		t.Fatalf("expected >= 6 chunks so batch 1 (1..4) completes before batch 2 drops, got %d", mock.totalChunks)
	}
	// Primary DoT delivers chunk 0 (START) and batch 1..4 (FETCH), then drops the socket on chunk 5.
	var droppedOnce atomic.Bool
	mock.dropAfterFn = func(op byte, chunkIdx int) bool {
		return op == dnsSubOpFetch && chunkIdx >= 5 && droppedOnce.CompareAndSwap(false, true)
	}
	// Secondary DoT returns corrupt TXT on chunk >= 5, forcing AAAA fallback ONLY for missing chunks.
	mock.corruptTXTFn = func(op byte, chunkIdx int) bool {
		return op == dnsSubOpFetch && chunkIdx >= 5
	}

	cert, pool := makeSelfSignedCert(t, "common.dot.dns.yandex.net")
	prevHook := dnsLeaseTLSConfigHook
	dnsLeaseTLSConfigHook = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	defer func() { dnsLeaseTLSConfigHook = prevHook }()

	ln1, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls1 listen: %v", err)
	}
	defer ln1.Close()
	ln2, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls2 listen: %v", err)
	}
	defer ln2.Close()
	mock.serveDoT(t, ln1)
	mock.serveDoT(t, ln2)

	reqJSON, _ := json.Marshal(dnsSubscriptionRequest{
		ShortUUID:    "subKeyFallback1",
		HWID:         strings.Repeat("ef", 32),
		Zone:         "l.stopstars.sbs",
		ServerPubKey: base64.RawURLEncoding.EncodeToString(mock.serverPub),
		Resolvers: []string{
			fmt.Sprintf("dot://%s#common.dot.dns.yandex.net", ln1.Addr().String()),
			fmt.Sprintf("dot://%s#common.dot.dns.yandex.net", ln2.Addr().String()),
		},
		TimeoutMs: 10000,
	})
	rawOut, err := FetchSubscriptionViaDNS(string(reqJSON))
	if err != nil {
		t.Fatalf("FetchSubscriptionViaDNS fallback failed: %v", err)
	}
	var resp dnsSubscriptionResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Status != 200 || resp.QType != "AAAA" || resp.Chunks != mock.totalChunks {
		t.Fatalf("unexpected fallback response: %+v", resp)
	}
	if mock.startCount.Load() != 1 {
		t.Fatalf("expected START only once (no duplicate START on fallback), got %d", mock.startCount.Load())
	}
	mock.mu.Lock()
	f0 := mock.fetchCounts[0]
	f1 := mock.fetchCounts[1]
	f4 := mock.fetchCounts[4]
	mock.mu.Unlock()
	if f0 != 0 || f1 != 1 || f4 != 1 {
		t.Fatalf("expected already-decrypted chunks 0..4 not to be re-fetched, got f0=%d f1=%d f4=%d", f0, f1, f4)
	}
	gotBytes, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if !bytes.Equal(gotBytes, gzBody) {
		t.Fatalf("assembled payload mismatch after DoT drop + TXT->AAAA fallback")
	}
}

func TestEncodeDNSSubscriptionStartQNameRespects253CharLimit(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519: %v", err)
	}
	pub := priv.PublicKey().Bytes()
	req := dnsSubscriptionRequest{
		ShortUUID:    strings.Repeat("S", 40),
		HWID:         strings.Repeat("12", 32),
		OriginHost:   "long-alias.stopstars.sbs",
		Model:        strings.Repeat("VeryLongDeviceModelName-", 4),
		Zone:         "l.stopstars.sbs",
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
	}
	fqdn, header, symKey, err := encodeDNSSubscriptionStartQName(req, dnsSubDefaultTXTChunkSize, 1_760_000_000)
	if err != nil {
		t.Fatalf("encodeDNSSubscriptionStartQName failed: %v", err)
	}
	qname := strings.TrimSuffix(fqdn, ".")
	if len(qname) > 253 {
		t.Fatalf("QNAME length %d exceeds 253 bytes: %s", len(qname), qname)
	}
	for _, lbl := range strings.Split(qname, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			t.Fatalf("invalid DNS label length %d in %s", len(lbl), qname)
		}
	}

	// Verify server-side decryption recovers short_uuid cleanly.
	prefix := strings.TrimSuffix(strings.ToLower(qname), ".l.stopstars.sbs")
	joined := strings.ToUpper(strings.ReplaceAll(prefix, ".", ""))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(joined)
	if err != nil {
		t.Fatalf("base32 decode: %v", err)
	}
	aead, _ := chacha20poly1305.New(symKey)
	hdrHash := sha256.Sum256(header)
	nonce := append([]byte{0x01}, hdrHash[:11]...)
	plain, err := aead.Open(nil, nonce, raw[dnsSubStartHeaderLen:], header)
	if err != nil {
		t.Fatalf("AEAD open failed: %v", err)
	}
	uLen := int(plain[0])
	if gotUUID := string(plain[1 : 1+uLen]); gotUUID != req.ShortUUID {
		t.Fatalf("decoded short_uuid %q != %q", gotUUID, req.ShortUUID)
	}
}

func TestFetchTurnLeaseViaDNSPlainRaceDoesNotStarveUDP(t *testing.T) {
	const zone = "l.stopstars.sbs"
	const token = "test-lease-token-plain-race-001"

	origStagger := plainLeaseStaggerDelay
	plainLeaseStaggerDelay = 100 * time.Millisecond
	t.Cleanup(func() { plainLeaseStaggerDelay = origStagger })

	// Start a TCP listener that accepts and stalls (simulating blackholed TCP/53).
	stalledTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer stalledTCP.Close()
	go func() {
		for {
			c, aerr := stalledTCP.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()

	// Start a fast UDP DNS server returning a valid encrypted TXT lease response.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			ct := buildTestEncryptedLeaseResponse(t, req.Question[0].Name, zone, token, dnsLeaseStatusOK, 9)
			b64 := base64.StdEncoding.EncodeToString(ct)
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Authoritative = true
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
				Txt: []string{b64},
			})
			wire, _ := resp.Pack()
			_, _ = udpConn.WriteTo(wire, from)
		}
	}()

	reqPayload, _ := json.Marshal(dnsLeaseRequest{
		UID:        42,
		LeaseToken: token,
		HWID:       "ANDROIDHWID999999",
		Zone:       zone,
		Resolvers: []string{
			"tcp://" + stalledTCP.Addr().String(),
			"udp://" + udpConn.LocalAddr().String(),
		},
		Streams:   2,
		TimeoutMs: 5000,
	})

	start := time.Now()
	rawOut, err := FetchTurnLeaseViaDNS(string(reqPayload))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("FetchTurnLeaseViaDNS failed: %v", err)
	}
	var out dnsLeaseResponseJSON
	if err := json.Unmarshal([]byte(rawOut), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if out.Status != dnsLeaseStatusOK || out.QType != "TXT" || !strings.HasPrefix(out.Resolver, "udp://") {
		t.Fatalf("expected UDP TXT winner, got: %+v", out)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected plain race to bypass stalled TCP quickly, took %s", elapsed)
	}
}

func TestDialProtectedDNSRetriesAcrossVPNSessionTransition(t *testing.T) {
	origBackoffs := protectedDNSSessionEndBackoffs
	protectedDNSSessionEndBackoffs = []time.Duration{
		20 * time.Millisecond,
		30 * time.Millisecond,
		50 * time.Millisecond,
	}
	t.Cleanup(func() { protectedDNSSessionEndBackoffs = origBackoffs })

	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpSrv.Close()

	var attempts atomic.Int32
	androidProtectMu.Lock()
	prevProtect := androidProtectFn
	androidProtectFn = func(fd int32) error {
		if attempts.Add(1) <= 2 {
			return fmt.Errorf("VPN session ended")
		}
		return nil
	}
	androidProtectMu.Unlock()
	t.Cleanup(func() {
		androidProtectMu.Lock()
		androidProtectFn = prevProtect
		androidProtectMu.Unlock()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialProtectedDNS(ctx, "udp", udpSrv.LocalAddr().String(), time.Second)
	if err != nil {
		t.Fatalf("expected dialProtectedDNS to succeed after VPN session transition, got: %v", err)
	}
	_ = conn.Close()
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 protect attempts across transition, got %d", got)
	}
}
