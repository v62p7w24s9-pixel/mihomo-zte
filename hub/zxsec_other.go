//go:build !linux

package hub

import "zte/zx279133sec"

func init() {
	initZXSecWithOpener(openPlatformZXSecBackend)
}

func openPlatformZXSecBackend() (zxsecBackend, error) {
	return nil, zx279133sec.ErrUnavailable
}

func syncNPUTunDevice(_ string) error {
	return zx279133sec.ErrUnavailable
}

func readSystemMemTotalKiB() uint64 {
	return 0
}
