package libbox

import (
	"testing"
)

func TestTurnBrokerProfilesValidateBeforeBootstrap(t *testing.T) {
	validLease := &brokerLeaseInput{
		LeaseID:    "lease-1",
		Provider:   "max",
		Username:   "1796245000:123456",
		Credential: "secret-cred",
		Servers:    []string{"155.212.193.10:19302"},
		Streams:    1,
	}
	if err := validateTurnBrokerProfile(true, "wd2.stopstars.sbs:56000", "password", "installation", validLease); err != nil {
		t.Fatal("valid turn-broker profile rejected:", err)
	}
	if _, err := StartVKTurnPrototype(`{"mode":"vk-turn","proxy":{"vk_link":"https://vk.com/call/join/abc"}}`); err == nil {
		t.Fatal("legacy vk-turn mode must be rejected")
	}
	for _, tc := range []struct {
		wrap             bool
		peer, pass, dev  string
		lease            *brokerLeaseInput
	}{
		{false, "wd2.stopstars.sbs:56000", "password", "installation", validLease},
		{true, "", "password", "installation", validLease},
		{true, "wd2.stopstars.sbs:56000", "", "installation", validLease},
		{true, "wd2.stopstars.sbs:56000", "password", "", validLease},
		{true, "wd2.stopstars.sbs:56000", "password", "installation", nil},
		{true, "wd2.stopstars.sbs:56000", "password", "installation", &brokerLeaseInput{Username: "u", Credential: "c"}},
	} {
		if err := validateTurnBrokerProfile(tc.wrap, tc.peer, tc.pass, tc.dev, tc.lease); err == nil {
			t.Fatalf("invalid turn-broker profile accepted: %+v", tc)
		}
	}
}
