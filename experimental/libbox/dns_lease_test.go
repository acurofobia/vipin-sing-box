package libbox

import (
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
