package executor

import (
	"testing"

	"github.com/metacubex/mihomo/config"

	"zte/zx279133sec"
)

func TestApplyConfigNotifiesZXSecAfterUpdateTun(t *testing.T) {
	prev := zx279133sec.OnApplyConfigHook
	t.Cleanup(func() {
		zx279133sec.OnApplyConfigHook = prev
	})

	var called bool
	var gotEnabled bool
	var gotDev string
	zx279133sec.OnApplyConfigHook = func(tunEnabled bool, tunDevice string) {
		called = true
		gotEnabled = tunEnabled
		gotDev = tunDevice
	}

	cfg, err := config.Parse([]byte(`
tun:
  enable: false
  device: prism0
`))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	ApplyConfig(cfg, false)
	if !called {
		t.Fatalf("expected zx279133sec.NotifyApplyConfig to be called during ApplyConfig")
	}
	if gotEnabled != false || gotDev != "prism0" {
		t.Fatalf("got (%v, %q), want (false, \"prism0\")", gotEnabled, gotDev)
	}
}
