// SPDX-License-Identifier: MIT
package tunnel

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type stubMihomoRule struct {
	rt      C.RuleType
	payload string
}

func (r stubMihomoRule) RuleType() C.RuleType                                     { return r.rt }
func (r stubMihomoRule) Match(*C.Metadata, C.RuleMatchHelper) (bool, string)      { return true, "DIRECT" }
func (r stubMihomoRule) Adapter() string                                          { return "DIRECT" }
func (r stubMihomoRule) Payload() string                                          { return r.payload }
func (r stubMihomoRule) ProviderNames() []string                                  { return nil }

type stubMihomoRuleWrapper struct {
	stubMihomoRule
	inner C.Rule
}

func (w stubMihomoRuleWrapper) SetDisabled(bool)    {}
func (w stubMihomoRuleWrapper) IsDisabled() bool    { return false }
func (w stubMihomoRuleWrapper) HitCount() uint64    { return 0 }
func (w stubMihomoRuleWrapper) HitAt() time.Time    { return time.Time{} }
func (w stubMihomoRuleWrapper) MissCount() uint64   { return 0 }
func (w stubMihomoRuleWrapper) MissAt() time.Time   { return time.Time{} }
func (w stubMihomoRuleWrapper) Unwrap() C.Rule      { return w.inner }

type stubMihomoRuleProvider struct {
	name string
	beh  P.RuleBehavior
}

func (p stubMihomoRuleProvider) Name() string                                        { return p.name }
func (p stubMihomoRuleProvider) VehicleType() P.VehicleType                          { return P.File }
func (p stubMihomoRuleProvider) Type() P.ProviderType                                { return P.Rule }
func (p stubMihomoRuleProvider) Initial() error                                      { return nil }
func (p stubMihomoRuleProvider) Update() error                                       { return nil }
func (p stubMihomoRuleProvider) Behavior() P.RuleBehavior                            { return p.beh }
func (p stubMihomoRuleProvider) Count() int                                          { return 1 }
func (p stubMihomoRuleProvider) Match(*C.Metadata, C.RuleMatchHelper) bool           { return true }
func (p stubMihomoRuleProvider) Strategy() any                                       { return nil }

func TestIsDestinationScopedMihomoRule(t *testing.T) {
	origMode := mode
	defer func() {
		mode = origMode
		UpdateRules(nil, nil, nil)
	}()
	mode = Rule

	UpdateRules(nil, nil, map[string]P.RuleProvider{
		"cn-domain":    stubMihomoRuleProvider{name: "cn-domain", beh: P.Domain},
		"cn-cidr":      stubMihomoRuleProvider{name: "cn-cidr", beh: P.IPCIDR},
		"mixed-custom": stubMihomoRuleProvider{name: "mixed-custom", beh: P.Classical},
	})

	meta := &C.Metadata{Type: C.TUN}

	// Destination-scoped allowlist (including nil final fallthrough & RuleWrapper)
	allowed := []C.Rule{
		nil,
		stubMihomoRule{rt: C.Domain, payload: "speedtest.cn"},
		stubMihomoRule{rt: C.DomainSuffix, payload: "qq.com"},
		stubMihomoRule{rt: C.GEOSITE, payload: "cn"},
		stubMihomoRule{rt: C.GEOIP, payload: "cn"},
		stubMihomoRule{rt: C.IPCIDR, payload: "223.5.5.0/24"},
		stubMihomoRule{rt: C.IPASN, payload: "4134"},
		stubMihomoRule{rt: C.MATCH},
		stubMihomoRuleWrapper{inner: stubMihomoRule{rt: C.RuleSet, payload: "cn-domain"}},
		stubMihomoRule{rt: C.RuleSet, payload: "cn-cidr"},
	}
	for i, r := range allowed {
		if !isDestinationScopedMihomoRule(meta, r) {
			t.Fatalf("case #%d (%+v): expected destination-scoped rule allowed", i, r)
		}
	}

	// Non-destination rules MUST be rejected so host/port/process rules never poison global direct_ht.
	denied := []C.Rule{
		stubMihomoRule{rt: C.DstPort, payload: "80"},
		stubMihomoRule{rt: C.SrcPort, payload: "5353"},
		stubMihomoRule{rt: C.SrcIPCIDR, payload: "192.168.5.10/32"},
		stubMihomoRule{rt: C.ProcessName, payload: "curl"},
		stubMihomoRule{rt: C.DSCP, payload: "46"},
		stubMihomoRule{rt: C.Network, payload: "udp"},
		stubMihomoRule{rt: C.AND},
		stubMihomoRule{rt: C.NOT},
		stubMihomoRule{rt: C.RuleSet, payload: "mixed-custom"}, // Classical RuleSet rejected!
		stubMihomoRule{rt: C.RuleSet, payload: "missing"},
	}
	for i, r := range denied {
		if isDestinationScopedMihomoRule(meta, r) {
			t.Fatalf("case #%d (%+v): expected non-destination rule rejected", i, r)
		}
	}

	// Temporary Mode == Direct MUST be rejected (FG-PRISM3-48).
	mode = Direct
	if isDestinationScopedMihomoRule(meta, nil) {
		t.Fatalf("temporary mode=Direct must not poison global 30m direct_ht")
	}
}
