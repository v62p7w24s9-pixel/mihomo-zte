package config

import (
	"net/netip"
	"testing"
)

func TestParseTunAddressesC3(t *testing.T) {
	t.Run("empty_config_and_zero_host_fakeip_avoid_dot_zero", func(t *testing.T) {
		gen := &General{IPv6: false}
		dnsCfg := &DNS{FakeIPRange: netip.MustParsePrefix("198.18.0.0/16")}
		if err := parseTun(RawTun{Enable: true, Device: "prism0"}, dnsCfg, gen); err != nil {
			t.Fatalf("parseTun error: %v", err)
		}
		wantV4 := netip.MustParsePrefix("198.18.0.1/30")
		if len(gen.Tun.Inet4Address) != 1 || gen.Tun.Inet4Address[0] != wantV4 {
			t.Fatalf("Inet4Address = %v, want [%v]", gen.Tun.Inet4Address, wantV4)
		}
		if len(gen.Tun.Inet6Address) != 0 {
			t.Fatalf("Inet6Address should be empty when general.IPv6=false, got %v", gen.Tun.Inet6Address)
		}

		// Also verify invalid/unset FakeIPRange defaults cleanly to 198.18.0.1/30.
		genDefault := &General{IPv6: false}
		if err := parseTun(RawTun{}, &DNS{}, genDefault); err != nil {
			t.Fatalf("parseTun empty DNS error: %v", err)
		}
		if len(genDefault.Tun.Inet4Address) != 1 || genDefault.Tun.Inet4Address[0] != wantV4 {
			t.Fatalf("default Inet4Address = %v, want [%v]", genDefault.Tun.Inet4Address, wantV4)
		}

		// Verify YAML unmarshal with 198.18.0.0/16 and empty tun.inet4-address never produces .0/30.
		rawCfg, err := UnmarshalRawConfig([]byte(`
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/16
  default-nameserver: [114.114.114.114]
  nameserver: [114.114.114.114]
tun:
  enable: true
  device: prism0
`))
		if err != nil {
			t.Fatalf("UnmarshalRawConfig: %v", err)
		}
		genYAML, err := parseGeneral(rawCfg)
		if err != nil {
			t.Fatalf("parseGeneral: %v", err)
		}
		parseIPV6(rawCfg)
		dnsYAML, err := parseDNS(rawCfg, nil)
		if err != nil {
			t.Fatalf("parseDNS: %v", err)
		}
		if err := parseTun(rawCfg.Tun, dnsYAML, genYAML); err != nil {
			t.Fatalf("parseTun YAML: %v", err)
		}
		if len(genYAML.Tun.Inet4Address) != 1 || genYAML.Tun.Inet4Address[0] != wantV4 {
			t.Fatalf("YAML Inet4Address = %v, want [%v]", genYAML.Tun.Inet4Address, wantV4)
		}
		if len(genYAML.Tun.Inet6Address) != 0 {
			t.Fatalf("YAML Inet6Address = %v, want empty when ipv6=false", genYAML.Tun.Inet6Address)
		}
	})

	t.Run("explicit_inet4_and_inet6_preserved", func(t *testing.T) {
		rawCfg, err := UnmarshalRawConfig([]byte(`
ipv6: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/16
  default-nameserver: [114.114.114.114]
  nameserver: [114.114.114.114]
tun:
  enable: true
  device: prism0
  gso: true
  gso-max-size: 65536
  inet4-address:
    - 10.255.0.1/30
  inet6-address:
    - fd00:cafe::1/126
`))
		if err != nil {
			t.Fatalf("UnmarshalRawConfig error: %v", err)
		}
		gen, err := parseGeneral(rawCfg)
		if err != nil {
			t.Fatalf("parseGeneral error: %v", err)
		}
		parseIPV6(rawCfg)
		dnsCfg, err := parseDNS(rawCfg, nil)
		if err != nil {
			t.Fatalf("parseDNS error: %v", err)
		}
		if err := parseTun(rawCfg.Tun, dnsCfg, gen); err != nil {
			t.Fatalf("parseTun error: %v", err)
		}

		wantV4 := netip.MustParsePrefix("10.255.0.1/30")
		if len(gen.Tun.Inet4Address) != 1 || gen.Tun.Inet4Address[0] != wantV4 {
			t.Fatalf("explicit Inet4Address overwritten: got %v, want [%v]", gen.Tun.Inet4Address, wantV4)
		}
		if verifyIP6() {
			wantV6 := netip.MustParsePrefix("fd00:cafe::1/126")
			if len(gen.Tun.Inet6Address) != 1 || gen.Tun.Inet6Address[0] != wantV6 {
				t.Fatalf("explicit Inet6Address = %v, want [%v]", gen.Tun.Inet6Address, wantV6)
			}
		}
	})

	t.Run("ipv6_enabled_empty_inet6_injects_isolated_ula", func(t *testing.T) {
		gen := &General{IPv6: true}
		dnsCfg := &DNS{
			FakeIPRange:  netip.MustParsePrefix("198.18.0.0/16"),
			FakeIPRange6: netip.MustParsePrefix("fc00::/18"),
		}
		if err := parseTun(RawTun{Enable: true, Device: "prism0"}, dnsCfg, gen); err != nil {
			t.Fatalf("parseTun error: %v", err)
		}
		wantV4 := netip.MustParsePrefix("198.18.0.1/30")
		wantV6 := netip.MustParsePrefix("fdfe:dcba:9876::1/126")
		if len(gen.Tun.Inet4Address) != 1 || gen.Tun.Inet4Address[0] != wantV4 {
			t.Fatalf("Inet4Address = %v, want [%v]", gen.Tun.Inet4Address, wantV4)
		}
		if len(gen.Tun.Inet6Address) != 1 || gen.Tun.Inet6Address[0] != wantV6 {
			t.Fatalf("Inet6Address = %v, want [%v]", gen.Tun.Inet6Address, wantV6)
		}
		if dnsCfg.FakeIPRange6.Contains(gen.Tun.Inet6Address[0].Addr()) {
			t.Fatalf("Tun Inet6Address %v must not overlap FakeIPRange6 %v", gen.Tun.Inet6Address[0], dnsCfg.FakeIPRange6)
		}
	})
}
