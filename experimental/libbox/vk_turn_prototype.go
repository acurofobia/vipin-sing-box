package libbox

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
	"github.com/sagernet/sing-box/experimental/libbox/internal/oomprofile"
	"github.com/sagernet/sing-box/protocol/vkturn"
)

type VKTurnPrototypeSession struct {
	ID            int64
	Configuration string
}

type brokerLeaseInput struct {
	LeaseID                    string   `json:"lease_id"`
	Provider                   string   `json:"provider"`
	Username                   string   `json:"username"`
	Credential                 string   `json:"credential"`
	Servers                    []string `json:"servers"`
	BackupServers              []string `json:"backup_servers"`
	Streams                    int      `json:"streams"`
	OmitRequestedAddressFamily *bool    `json:"omit_requested_address_family"`
	SendRefreshZeroOnClose     *bool    `json:"send_refresh_zero_on_close"`
	Quirks                     *struct {
		OmitRequestedAddressFamily bool `json:"omit_requested_address_family"`
		SendRefreshZeroOnClose     bool `json:"send_refresh_zero_on_close"`
	} `json:"quirks"`
	ExpiresAt    string `json:"expires_at"`
	RefreshAfter string `json:"refresh_after"`
}

func (in *brokerLeaseInput) toProxyLease() (proxy.BrokerLease, error) {
	if in == nil {
		return proxy.BrokerLease{}, fmt.Errorf("missing broker_lease")
	}
	for _, value := range []string{in.LeaseID, in.Provider, in.Username, in.Credential} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return proxy.BrokerLease{}, fmt.Errorf("invalid control characters in broker lease")
		}
	}
	for _, addr := range append(append([]string(nil), in.Servers...), in.BackupServers...) {
		if strings.ContainsAny(addr, "\r\n\x00") {
			return proxy.BrokerLease{}, fmt.Errorf("invalid control characters in broker relay address")
		}
		if _, _, err := net.SplitHostPort(strings.TrimSpace(addr)); err != nil {
			return proxy.BrokerLease{}, fmt.Errorf("invalid broker relay address")
		}
	}
	if strings.TrimSpace(in.Username) == "" || strings.TrimSpace(in.Credential) == "" || len(in.Servers) == 0 {
		return proxy.BrokerLease{}, fmt.Errorf("incomplete broker lease")
	}
	omitFamily := true
	refreshZero := true
	if in.Quirks != nil {
		omitFamily = in.Quirks.OmitRequestedAddressFamily
		refreshZero = in.Quirks.SendRefreshZeroOnClose
	}
	if in.OmitRequestedAddressFamily != nil {
		omitFamily = *in.OmitRequestedAddressFamily
	}
	if in.SendRefreshZeroOnClose != nil {
		refreshZero = *in.SendRefreshZeroOnClose
	}
	var expiresAt, refreshAfter time.Time
	if strings.TrimSpace(in.ExpiresAt) != "" {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(in.ExpiresAt)); err == nil {
			expiresAt = parsed
		}
	}
	if strings.TrimSpace(in.RefreshAfter) != "" {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(in.RefreshAfter)); err == nil {
			refreshAfter = parsed
		}
	}
	streams := in.Streams
	if streams <= 0 || streams > len(in.Servers) {
		streams = len(in.Servers)
	}
	if streams > 12 {
		streams = 12
	}
	return proxy.BrokerLease{
		LeaseID:                    strings.TrimSpace(in.LeaseID),
		Provider:                   strings.TrimSpace(in.Provider),
		Username:                   strings.TrimSpace(in.Username),
		Credential:                 strings.TrimSpace(in.Credential),
		Servers:                    in.Servers,
		BackupServers:              in.BackupServers,
		Streams:                    streams,
		OmitRequestedAddressFamily: omitFamily,
		SendRefreshZeroOnClose:     refreshZero,
		ExpiresAt:                  expiresAt,
		RefreshAfter:               refreshAfter,
	}, nil
}

// StartVKTurnPrototype bootstraps the TURN broker transport (or builds VLESS /
// baseline sing-box configuration). WireGuard is created by sing-box from the
// returned configuration within the same Go runtime.
func StartVKTurnPrototype(input string) (*VKTurnPrototypeSession, error) {
	if !vkturn.SessionsStopped() {
		return nil, fmt.Errorf("previous TURN workers are still stopping")
	}
	var settings struct {
		Route          json.RawMessage   `json:"route"`
		Generation     int64             `json:"generation"`
		Baseline       bool              `json:"baseline"`
		Mode           string            `json:"mode"`
		VLESS          json.RawMessage   `json:"vless"`
		VLESSOutbounds []json.RawMessage `json:"vless_outbounds"`
		VLESSPrimary   string            `json:"vless_primary"`
		Proxy          struct {
			PeerAddr         string            `json:"peer_addr"`
			UseUDP           *bool             `json:"use_udp"`
			AllowTCPFallback *bool             `json:"allow_tcp_fallback"`
			AllowUDPFallback *bool             `json:"allow_udp_fallback"`
			UseWrapA         *bool             `json:"use_wrap_a"`
			Password         string            `json:"wrap_a_password"`
			DeviceID         string            `json:"device_id"`
			NumConns         int               `json:"num_conns"`
			BrokerLease      *brokerLeaseInput `json:"broker_lease"`
		} `json:"proxy"`
	}
	if err := json.Unmarshal([]byte(input), &settings); err != nil {
		return nil, fmt.Errorf("invalid prototype settings")
	}
	if settings.Baseline {
		text, err := vkturn.BuildConfiguration(settings.Route, nil, 0)
		return &VKTurnPrototypeSession{Configuration: text}, err
	}
	if settings.Mode == "vless" {
		if settings.VLESSOutbounds != nil || settings.VLESSPrimary != "" {
			if len(settings.VLESS) != 0 {
				return nil, fmt.Errorf("conflicting VLESS inputs")
			}
			text, err := vkturn.BuildVLESSFailoverConfiguration(settings.Route, settings.VLESSOutbounds, settings.VLESSPrimary)
			return &VKTurnPrototypeSession{Configuration: text}, err
		}
		text, err := vkturn.BuildVLESSConfiguration(settings.Route, settings.VLESS)
		return &VKTurnPrototypeSession{Configuration: text}, err
	}
	if settings.Mode != "turn-broker" {
		return nil, fmt.Errorf("unsupported connection mode %q", settings.Mode)
	}
	pc := settings.Proxy
	useWrapA := true
	if pc.UseWrapA != nil {
		useWrapA = *pc.UseWrapA
	}
	if err := validateTurnBrokerProfile(useWrapA, pc.PeerAddr, pc.Password, pc.DeviceID, pc.BrokerLease); err != nil {
		return nil, err
	}
	lease, err := pc.BrokerLease.toProxyLease()
	if err != nil {
		return nil, err
	}
	numConns := pc.NumConns
	if numConns <= 0 {
		numConns = lease.Streams
	}
	if numConns < 1 || numConns > 12 {
		return nil, fmt.Errorf("TURN stream count must be 1...12")
	}
	if numConns > len(lease.Servers) {
		numConns = len(lease.Servers)
	}
	useUDP := false
	if pc.UseUDP != nil {
		useUDP = *pc.UseUDP
	}
	allowTCPFallback := true
	if pc.AllowTCPFallback != nil {
		allowTCPFallback = *pc.AllowTCPFallback
	}
	allowUDPFallback := true
	if pc.AllowUDPFallback != nil {
		allowUDPFallback = *pc.AllowUDPFallback
	}
	prototypeLogs.reset([]string{pc.Password, pc.DeviceID, lease.Username, lease.Credential, lease.LeaseID})
	p := proxy.NewProxy(proxy.Config{
		PeerAddr:         pc.PeerAddr,
		UseUDP:           useUDP,
		AllowTCPFallback: allowTCPFallback,
		AllowUDPFallback: allowUDPFallback,
		UseWrapA:         true,
		WrapAPassword:    pc.Password,
		DeviceID:         pc.DeviceID,
		NumConns:         numConns,
		BrokerLease:      &lease,
	})
	if settings.Generation == 0 {
		settings.Generation = vkturn.BeginSession()
	}
	id, err := vkturn.AddSession(p, settings.Generation)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			vkturn.StopSession(id)
		}
	}()
	if err := p.WaitBootstrap(45 * time.Second); err != nil {
		return nil, fmt.Errorf("TURN broker bootstrap failed: %w", err)
	}
	provision, err := p.WaitWrapAProvision(30 * time.Second)
	if err != nil {
		return nil, fmt.Errorf("WRAP-A provisioning failed: %w", err)
	}
	privateKey, err := hex.DecodeString(provision.PrivateKeyHex)
	if err != nil || len(privateKey) != 32 {
		return nil, fmt.Errorf("invalid provisioned private key")
	}
	publicKey, err := hex.DecodeString(provision.PeerPublicKeyHex)
	if err != nil || len(publicKey) != 32 {
		return nil, fmt.Errorf("invalid provisioned public key")
	}
	// Match vk-turn-proxy-ios: accept server-provisioned MTU in [1200..1280],
	// defaulting to 1280 (TCP-default TURN segments over MSS; UDP fallback clears
	// IPv4 DF via sockopt_linux.go). BuildConfiguration aligns TUN MTU to wg.MTU.
	const turnWireGuardDefaultMTU = 1280
	wg := vkturn.WireGuardConfig{
		PrivateKey: base64.StdEncoding.EncodeToString(privateKey),
		PublicKey:  base64.StdEncoding.EncodeToString(publicKey),
		Address:    provision.Address,
		MTU:        provision.MTU,
	}
	if wg.MTU < 1200 || wg.MTU > turnWireGuardDefaultMTU {
		wg.MTU = turnWireGuardDefaultMTU
	}
	text, err := vkturn.BuildConfiguration(settings.Route, &wg, id)
	if err != nil {
		return nil, err
	}
	if err := vkturn.CheckSession(id, settings.Generation); err != nil {
		return nil, err
	}
	success = true
	return &VKTurnPrototypeSession{ID: id, Configuration: text}, nil
}

// UpdateVKTurnBrokerLease hot-updates credentials and relay servers for a live
// turn-broker session without interrupting active connections.
func UpdateVKTurnBrokerLease(sessionID int64, leaseJSON string) error {
	var raw brokerLeaseInput
	if err := json.Unmarshal([]byte(leaseJSON), &raw); err != nil {
		return fmt.Errorf("invalid broker lease JSON")
	}
	lease, err := raw.toProxyLease()
	if err != nil {
		return err
	}
	prototypeLogs.addSecrets([]string{lease.Username, lease.Credential, lease.LeaseID})
	return vkturn.UpdateBrokerLease(sessionID, lease)
}

func StopVKTurnPrototype(id int64) { vkturn.StopSession(id) }

func NotifyVKTurnNetworkChanged(id, generation int64) bool {
	return vkturn.NotifyNetworkChanged(id, generation)
}

func NotifyVKTurnWake(id, generation int64) bool {
	return vkturn.NotifyWake(id, generation)
}

func CancelVKTurnPrototype() {
	prototypeLogs.Lock()
	prototypeLogs.active = false
	prototypeLogs.server = nil
	prototypeLogs.Unlock()
	vkturn.CancelSessions()
}

// Invalidation is safe on Android's ingress gate: it never waits for workers.
func InvalidateVKTurnPrototype() { vkturn.InvalidateSessions() }

// A timeout is not proof of shutdown. Android must keep reconnect disabled
// until this returns true, even after CancelVKTurnPrototype has returned.
func VerifyAndroidTransportStopped() bool { return vkturn.SessionsStopped() }

// BeginVKTurnPrototype must run before asynchronous bootstrap dispatch.
func BeginVKTurnPrototype() int64 {
	beginPrototypeLogs()
	return vkturn.BeginSession()
}

type VKTurnPrototypeStats struct {
	ActiveConnections       int32
	TxBytes                 int64
	RxBytes                 int64
	Error                   string
	BrokerNeedsRotation     bool
	BrokerFailedServersJSON string
	BrokerAuthError         string
	BrokerUsingTCPFallback  bool
	BrokerUsingUDPFallback  bool
}

func GetVKTurnPrototypeStats(id int64) *VKTurnPrototypeStats {
	s := vkturn.SessionStats(id)
	health := vkturn.BrokerHealth(id)
	failedJSON := "[]"
	if len(health.FailedServers) > 0 {
		if encoded, err := json.Marshal(health.FailedServers); err == nil {
			failedJSON = string(encoded)
		}
	}
	return &VKTurnPrototypeStats{
		ActiveConnections:       s.ActiveConns,
		TxBytes:                 s.TxBytes,
		RxBytes:                 s.RxBytes,
		Error:                   vkturn.SessionError(id),
		BrokerNeedsRotation:     health.NeedsRotation,
		BrokerFailedServersJSON: failedJSON,
		BrokerAuthError:         health.AuthError,
		BrokerUsingTCPFallback:  health.UsingTCPFallback,
		BrokerUsingUDPFallback:  health.UsingUDPFallback,
	}
}

// VerifyVKTurnPrototypeOOMProfiles exercises the former crash path on the device
// before the steady measurement. It does not synthesize a system pressure event.
func VerifyVKTurnPrototypeOOMProfiles(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	for _, name := range oomReportProfiles {
		if err := oomprofile.WriteFile(filepath.Join(directory, name+".pb"), name); err != nil {
			return err
		}
	}
	status, err := json.Marshal(struct {
		OK              bool   `json:"ok"`
		GoVersion       string `json:"go_version"`
		ProfilesWritten int    `json:"profiles_written"`
	}{true, runtime.Version(), len(oomReportProfiles)})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "verified.json"), status, 0600)
}

// Validate the broker profile before starting any TURN workers.
func validateTurnBrokerProfile(wrapA bool, peerAddr, password, deviceID string, lease *brokerLeaseInput) error {
	if !wrapA {
		return fmt.Errorf("turn-broker requires WRAP-A transport")
	}
	if strings.TrimSpace(peerAddr) == "" || strings.TrimSpace(password) == "" || strings.TrimSpace(deviceID) == "" {
		return fmt.Errorf("turn-broker requires peer address, gateway password, and installation device ID")
	}
	for _, value := range []string{peerAddr, password, deviceID} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("invalid control characters in TURN settings")
		}
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(peerAddr)); err != nil {
		return fmt.Errorf("invalid TURN peer address")
	}
	_, err := lease.toProxyLease()
	return err
}
