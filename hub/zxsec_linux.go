//go:build linux

package hub

import (
	"crypto/cipher"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"zte/zx279133sec"
)

const (
	zteNNPDevPath          = "/dev/nnp"
	zteNPUCtlDevPath       = "/dev/zx279133-ctl"
	zteNPUCtlVersion       = 2
	zteNPUTunOpSetCmd      = 1
	zteNPUTunCmdMax        = 512
	zteNPUCtlIocTunOpLinux = uintptr(0xc2604e0a) // _IOWR('N', 0x0a, struct zte_npu_tun_op_req [608B])
)

// zteNPUTunOpReq mirrors UAPI struct zte_npu_tun_op_req (608 bytes) from zte_npu_ctl.h.
type zteNPUTunOpReq struct {
	Version          uint32
	Op               uint32
	Flags            uint32
	Reserved0        uint32
	Enabled          uint8
	Active           uint8
	AutoDiscover     uint8
	RouteFIB         uint8
	PPUArmed         uint8
	RSSIsolated      uint8
	ESPRSSActive     uint8
	DevCount         uint8
	RXXmitPackets    uint64
	RXXmitBytes      uint64
	RXCsumValid      uint64
	RXRouteHits      uint64
	RXBypassHits     uint64
	RXRingDrops      uint64
	RXFallbacks      uint64
	RXESPHashPackets uint64
	CmdLen           uint32
	Reserved         uint32
	Cmd              [zteNPUTunCmdMax]byte
}

var _ [608]byte = [unsafe.Sizeof(zteNPUTunOpReq{})]byte{}

type realZXSecBackend struct {
	dev *zx279133sec.Device
}

func isReadOnlyMihomoCLI() bool {
	if len(os.Args) < 2 || strings.HasSuffix(os.Args[0], ".test") {
		return false
	}
	for _, a := range os.Args[1:] {
		switch a {
		case "-v", "-version", "--version", "-t", "-h", "--help":
			return true
		}
	}
	return false
}

func init() {
	if isReadOnlyMihomoCLI() {
		return
	}
	initZXSecWithOpener(openPlatformZXSecBackend)
}

func openPlatformZXSecBackend() (zxsecBackend, error) {
	dev, err := zx279133sec.DefaultDevice()
	if err != nil {
		return nil, err
	}
	return &realZXSecBackend{dev: dev}, nil
}

func (b *realZXSecBackend) Info() zx279133sec.Info {
	if b == nil || b.dev == nil {
		return zx279133sec.Info{}
	}
	return b.dev.Info()
}

func (b *realZXSecBackend) NewAESGCM(alg uint32, key []byte) (cipher.AEAD, bool, error) {
	if b == nil || b.dev == nil {
		return nil, false, zx279133sec.ErrUnavailable
	}
	info := b.dev.Info()
	if (info.AlgMask & (uint64(1) << alg)) == 0 {
		return nil, false, zx279133sec.ErrUnavailable
	}
	aead, err := zx279133sec.NewAESGCM(key)
	if err != nil {
		return nil, false, err
	}
	if _, ok := aead.(io.Closer); ok {
		return aead, true, nil
	}
	return aead, false, syscall.ENOSPC
}

func (b *realZXSecBackend) NewAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	if b == nil || b.dev == nil {
		return nil, false, zx279133sec.ErrUnavailable
	}
	info := b.dev.Info()
	if len(key) != 16 || (info.AlgMask&(uint64(1)<<zx279133sec.AlgAES128CCM)) == 0 {
		return nil, false, zx279133sec.ErrUnavailable
	}
	aead, err := zx279133sec.NewAESCCM(key, tagSize)
	if err != nil {
		return nil, false, err
	}
	if _, ok := aead.(io.Closer); ok {
		return aead, true, nil
	}
	return aead, false, syscall.ENOSPC
}

func (b *realZXSecBackend) NewAESCTR(alg uint32, key, iv []byte) (cipher.Stream, bool, error) {
	if b == nil || b.dev == nil {
		return nil, false, zx279133sec.ErrUnavailable
	}
	info := b.dev.Info()
	if (info.AlgMask & (uint64(1) << alg)) == 0 {
		return nil, false, zx279133sec.ErrUnavailable
	}
	stream, err := zx279133sec.NewAESCTR(key, iv)
	if err != nil {
		return nil, false, err
	}
	if _, ok := stream.(io.Closer); ok {
		return stream, true, nil
	}
	return stream, false, syscall.ENOSPC
}

func (b *realZXSecBackend) NewAESCBC(alg uint32, key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	if b == nil || b.dev == nil {
		return nil, false, zx279133sec.ErrUnavailable
	}
	info := b.dev.Info()
	if (info.AlgMask & (uint64(1) << alg)) == 0 {
		return nil, false, zx279133sec.ErrUnavailable
	}
	mode, err := zx279133sec.NewAESCBCWithThreshold(key, iv, decrypt, 0)
	if err != nil {
		return nil, false, err
	}
	if _, ok := mode.(io.Closer); ok {
		return mode, true, nil
	}
	return mode, false, syscall.ENOSPC
}

func (b *realZXSecBackend) NewHMACSHA256(key []byte) (hash.Hash, bool, error) {
	if b == nil || b.dev == nil {
		return nil, false, zx279133sec.ErrUnavailable
	}
	info := b.dev.Info()
	if (info.AlgMask & (uint64(1) << zx279133sec.AlgHMACSHA256)) == 0 {
		return nil, false, zx279133sec.ErrUnavailable
	}
	h, err := zx279133sec.NewHMACSHA256(key)
	if err != nil {
		return nil, false, err
	}
	if _, ok := h.(io.Closer); ok {
		return h, true, nil
	}
	return h, false, syscall.ENOSPC
}

func syncNPUTunDevice(cmd string) error {
	if len(cmd) == 0 || len(cmd) > zteNPUTunCmdMax {
		return zx279133sec.ErrInvalidArg
	}
	matches, _ := filepath.Glob("/sys/bus/platform/devices/*.ethernet/npu_tun")
	for _, sysfsPath := range matches {
		if err := os.WriteFile(sysfsPath, []byte(cmd+"\n"), 0o600); err == nil {
			return nil
		}
	}
	return syncNPUTunDeviceIoctl(cmd)
}

func syncNPUTunDeviceIoctl(cmd string) error {
	fd, err := syscall.Open(zteNNPDevPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = syscall.Open(zteNPUCtlDevPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
	}
	defer syscall.Close(fd)

	var req zteNPUTunOpReq
	req.Version = zteNPUCtlVersion
	req.Op = zteNPUTunOpSetCmd
	req.Flags = 0
	req.Reserved0 = 0
	req.CmdLen = uint32(len(cmd))
	copy(req.Cmd[:len(cmd)], cmd)

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		zteNPUCtlIocTunOpLinux,
		uintptr(unsafe.Pointer(&req)),
	)
	clear(req.Cmd[:])
	if errno != 0 {
		return errno
	}
	return nil
}

func readSystemMemTotalKiB() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseProcMemTotalKiB(string(data))
}
