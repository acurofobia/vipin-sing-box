package libbox

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/vkturn"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// TurnBootstrapTunnel holds a short-lived, in-process userspace TURN+WireGuard
// tunnel used exclusively to fetch/refresh subscription documents when HTTPS is
// blocked by allowlists. It never creates an Android VpnService or TUN device.
type TurnBootstrapTunnel struct {
	mu        sync.Mutex
	closed    bool
	sessionID int64
	instance  *box.Box
	wgOut     adapter.Outbound
	dnsRouter adapter.DNSRouter
	ctx       context.Context
	cancel    context.CancelFunc
	transport *http.Transport
}

type turnBootstrapTunnelConfig struct {
	PeerAddr         string            `json:"peer_addr"`
	UseUDP           *bool             `json:"use_udp"`
	AllowTCPFallback *bool             `json:"allow_tcp_fallback"`
	Password         string            `json:"wrap_a_password"`
	DeviceID         string            `json:"device_id"`
	NumConns         int               `json:"num_conns"`
	BrokerLease      *brokerLeaseInput `json:"broker_lease"`
	TimeoutMs        int               `json:"timeout_ms"`
}

type turnBootstrapHTTPRequest struct {
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	MaxBytes  int               `json:"max_bytes"`
	TimeoutMs int               `json:"timeout_ms"`
}

type turnBootstrapHTTPResponse struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers"`
	BodyBase64 string            `json:"body_base64"`
}

// OpenTurnBootstrapTunnel starts an isolated userspace MAX TURN + WRAP-A +
// WireGuard tunnel without opening a system TUN interface.
func OpenTurnBootstrapTunnel(configJSON string) (*TurnBootstrapTunnel, error) {
	var cfg turnBootstrapTunnelConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("invalid bootstrap tunnel JSON")
	}
	if err := validateTurnBrokerProfile(true, cfg.PeerAddr, cfg.Password, cfg.DeviceID, cfg.BrokerLease); err != nil {
		return nil, err
	}
	lease, err := cfg.BrokerLease.toProxyLease()
	if err != nil {
		return nil, err
	}
	numConns := cfg.NumConns
	if numConns <= 0 {
		numConns = lease.Streams
	}
	if numConns > 2 {
		numConns = 2
	}
	if numConns > len(lease.Servers) {
		numConns = len(lease.Servers)
	}
	if numConns < 1 {
		numConns = 1
	}
	useUDP := true
	if cfg.UseUDP != nil {
		useUDP = *cfg.UseUDP
	}
	allowTCP := true
	if cfg.AllowTCPFallback != nil {
		allowTCP = *cfg.AllowTCPFallback
	}
	openTimeout := 25 * time.Second
	if cfg.TimeoutMs >= 5000 && cfg.TimeoutMs <= 60000 {
		openTimeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	p := proxy.NewProxy(proxy.Config{
		PeerAddr:         cfg.PeerAddr,
		UseUDP:           useUDP,
		AllowTCPFallback: allowTCP,
		UseWrapA:         true,
		WrapAPassword:    cfg.Password,
		DeviceID:         cfg.DeviceID,
		NumConns:         numConns,
		BrokerLease:      &lease,
	})
	sessionID := vkturn.AddBootstrapSession(p)
	cleanup := true
	defer func() {
		if cleanup {
			vkturn.StopBootstrapSession(sessionID)
		}
	}()

	if err := p.WaitBootstrap(openTimeout); err != nil {
		return nil, fmt.Errorf("bootstrap TURN failed: %w", err)
	}
	provision, err := p.WaitWrapAProvision(openTimeout)
	if err != nil {
		return nil, fmt.Errorf("bootstrap WRAP-A provisioning failed: %w", err)
	}
	privBytes, err := hex.DecodeString(provision.PrivateKeyHex)
	if err != nil || len(privBytes) != 32 {
		return nil, errors.New("invalid bootstrap WireGuard private key")
	}
	pubBytes, err := hex.DecodeString(provision.PeerPublicKeyHex)
	if err != nil || len(pubBytes) != 32 {
		return nil, errors.New("invalid bootstrap WireGuard public key")
	}
	mtu := provision.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1280
	}
	configText, err := buildBootstrapBoxConfig(
		sessionID,
		base64.StdEncoding.EncodeToString(privBytes),
		base64.StdEncoding.EncodeToString(pubBytes),
		provision.Address,
		mtu,
	)
	if err != nil {
		return nil, err
	}

	baseCtx := baseContext(nil)
	options, err := parseConfig(baseCtx, configText)
	if err != nil {
		return nil, fmt.Errorf("bootstrap sing-box config invalid: %w", err)
	}
	runCtx, cancel := context.WithCancel(baseCtx)
	runCtx = service.ContextWith[adapter.PlatformInterface](runCtx, &probePlatformInterface{})
	instance, err := box.New(box.Options{Context: runCtx, Options: options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("bootstrap sing-box init failed: %w", err)
	}
	if err := instance.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("bootstrap sing-box start failed: %w", err)
	}
	wgOut, found := instance.Outbound().Outbound("vk-wg")
	if !found || wgOut == nil {
		instance.Close()
		cancel()
		return nil, errors.New("bootstrap WireGuard outbound missing")
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](runCtx)

	t := &TurnBootstrapTunnel{
		sessionID: sessionID,
		instance:  instance,
		wgOut:     wgOut,
		dnsRouter: dnsRouter,
		ctx:       runCtx,
		cancel:    cancel,
	}
	t.transport = &http.Transport{
		DialContext:        t.dialContext,
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    adapter.RootPoolFromContext(runCtx),
		},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	cleanup = false
	return t, nil
}

func buildBootstrapBoxConfig(sessionID int64, privKey, pubKey, address string, mtu int) (string, error) {
	if _, err := netip.ParsePrefix(address); err != nil {
		return "", errors.New("invalid WireGuard address")
	}
	doc := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"type":   "udp",
					"tag":    "dns",
					"server": "1.1.1.1",
					"detour": "vk-wg",
				},
			},
			"final":    "dns",
			"strategy": "ipv4_only",
		},
		"inbounds": []any{},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "vk-turn-transport", "tag": "vk-transport", "session": sessionID},
		},
		"endpoints": []any{
			map[string]any{
				"type":        "wireguard",
				"tag":         "vk-wg",
				"system":      false,
				"address":     []string{address},
				"private_key": privKey,
				"mtu":         mtu,
				"workers":     1,
				"peers": []any{
					map[string]any{
						"address":                       "127.0.0.1",
						"port":                          51820,
						"public_key":                    pubKey,
						"allowed_ips":                   []string{"0.0.0.0/0"},
						"persistent_keepalive_interval": 25,
					},
				},
				"detour": "vk-transport",
			},
		},
		"route": map[string]any{
			"final": "vk-wg",
			"rules": []any{
				map[string]any{"ip_version": 6, "action": "reject"},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (t *TurnBootstrapTunnel) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	var dest M.Socksaddr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		dest = M.SocksaddrFrom(ip, uint16(port))
	} else if t.dnsRouter != nil {
		ips, lookupErr := t.dnsRouter.Lookup(ctx, host, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
		if lookupErr != nil || len(ips) == 0 {
			if lookupErr == nil {
				lookupErr = fmt.Errorf("no IPv4 address for %s", host)
			}
			return nil, lookupErr
		}
		dest = M.SocksaddrFrom(ips[0], uint16(port))
	} else {
		dest = M.ParseSocksaddrHostPort(host, uint16(port))
	}
	return t.wgOut.DialContext(ctx, "tcp", dest)
}

// FetchHTTP performs one non-redirecting GET request through the in-process
// TURN+WireGuard tunnel and returns raw wire bytes (base64) + response headers.
func (t *TurnBootstrapTunnel) FetchHTTP(requestJSON string) (string, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return "", errors.New("bootstrap tunnel closed")
	}
	parentCtx := t.ctx
	transport := t.transport
	t.mu.Unlock()

	var req turnBootstrapHTTPRequest
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", errors.New("invalid bootstrap HTTP request JSON")
	}
	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") {
		return "", errors.New("invalid bootstrap HTTP URL")
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 || maxBytes > 16*1024*1024 {
		maxBytes = 8 * 1024 * 1024
	}
	timeout := 35 * time.Second
	if req.TimeoutMs >= 1000 && req.TimeoutMs <= 120000 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}

	reqCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return "", err
	}
	for k, v := range req.Headers {
		if strings.TrimSpace(k) != "" {
			httpReq.Header.Set(k, v)
		}
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, int64(maxBytes)+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return "", err
	}
	if len(body) > maxBytes {
		return "", errors.New("bootstrap HTTP response exceeds max_bytes")
	}

	headers := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			headers[strings.ToLower(k)] = vals[0]
		}
	}
	out, err := json.Marshal(turnBootstrapHTTPResponse{
		Status:     resp.StatusCode,
		Headers:    headers,
		BodyBase64: base64.StdEncoding.EncodeToString(body),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// Close tears down the in-process sing-box instance and releases TURN allocations.
func (t *TurnBootstrapTunnel) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	cancel := t.cancel
	transport := t.transport
	instance := t.instance
	sessionID := t.sessionID
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if transport != nil {
		transport.CloseIdleConnections()
	}
	if instance != nil {
		_ = instance.Close()
	}
	if sessionID < 0 {
		vkturn.StopBootstrapSession(sessionID)
	}
}
