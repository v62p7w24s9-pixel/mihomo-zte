// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

const (
	// Artix-7 Mode B (0x88B5 data / 0x88B6 ctrl, magic 0xF701) wire constants.
	FPGAEtherTypeData uint16 = 0x88B5
	FPGAEtherTypeCtrl uint16 = 0x88B6
	FPGAMagic         uint16 = 0xF701

	FPGACtrlOpRead  uint8 = 0x01
	FPGACtrlOpWrite uint8 = 0x02

	FPGARegMagicVer    uint16 = 0x0000
	FPGARegCtrl        uint16 = 0x0004
	FPGARegRxDataCount uint16 = 0x0010
	FPGARegScratch     uint16 = 0x0020

	fpgaScratchMagic uint32 = 0x5a54e90c
	FPGARegCryptoCap   uint16 = 0x0030
	FPGARegKeyDataBase uint16 = 0x0100
	FPGARegKeyMeta     uint16 = 0x0120

	FPGAMagicVerM3 uint32 = 0xa7e50003
	FPGAMagicVerM4 uint32 = 0xa7e50004

	FPGAAlgAES128GCM        uint8 = 0
	FPGAAlgAES256GCM        uint8 = 1
	FPGAAlgChaCha20Poly1305 uint8 = 2

	// Strict 512-slot BRAM partition:
	//   0..499 : Mode B Go AEAD sessions (mihomo / sing-box)
	// 500..507 : Mode A 4-Peer NPU zero-CPU hardware tunnels
	//     511  : Live non-disruptive hardware KAT self-test
	FPGAModeBMaxKeySlots = 500

	FPGAMinFrameLen       = 60
	FPGAMaxFrameLen       = 1966
	FPGABatchHeaderLen    = 22
	FPGAJobHeaderLen      = 24
	FPGATagLen            = 16
	FPGAMaxBatchJobs      = 32
	FPGARingWindow        = 4
	FPGAMaxSingleJobData  = 1840
	FPGAMaxSingleJobTotal = 1896
	FPGADefaultMinBytes   = 128

	EnvPrismFPGAOffload = "PRISM_FPGA_OFFLOAD"
	EnvPrismFPGAIface   = "PRISM_FPGA_IFACE"
	EnvPrismFPGAMAC     = "PRISM_FPGA_MAC"
	EnvPrismNoFPGA      = "PRISM_NO_FPGA"
	EnvPrismFPGAForce   = "PRISM_FPGA_FORCE"

	DefaultFPGAIface = "fpga0"
)

var defaultFPGADstMAC = [6]byte{0x02, 0xa7, 0xe5, 0x00, 0x00, 0x01}

// FPGAOffloadPolicy describes how FPGA Mode B coordinates with BTTL SEC.
type FPGAOffloadPolicy string

const (
	FPGAPolicyOff  FPGAOffloadPolicy = "off"
	FPGAPolicyAuto FPGAOffloadPolicy = "auto" // ChaCha20 -> FPGA; AES-GCM -> SEC primary + FPGA overflow
	FPGAPolicyAll  FPGAOffloadPolicy = "all"  // ChaCha20 + AES-128/256-GCM (128..1840B) -> FPGA, >1840B -> SEC/SW
)

// ResolveFPGAPolicy parses PRISM_NO_FPGA / PRISM_FPGA_OFFLOAD / DisabledByEnv.
func ResolveFPGAPolicy() FPGAOffloadPolicy {
	if isEnvTrue(EnvPrismNoFPGA) {
		return FPGAPolicyOff
	}
	if DisabledByEnv() && !isEnvTrue(EnvPrismFPGAForce) {
		return FPGAPolicyOff
	}
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvPrismFPGAOffload)))
	switch raw {
	case "0", "off", "false", "no", "disabled":
		return FPGAPolicyOff
	case "2", "all", "prefer", "prefer_fpga", "full":
		return FPGAPolicyAll
	default:
		return FPGAPolicyAuto
	}
}

// FPGAOffloadEnabled reports whether FPGA Mode B policy is enabled ("auto" or "all").
func FPGAOffloadEnabled() bool {
	return ResolveFPGAPolicy() != FPGAPolicyOff
}

// PreferFPGAForAES reports whether 128..1840B AES-128/256-GCM should prefer FPGA over BTTL SEC.
func PreferFPGAForAES() bool {
	return ResolveFPGAPolicy() == FPGAPolicyAll
}

func resolveFPGAIface() string {
	if v := strings.TrimSpace(os.Getenv(EnvPrismFPGAIface)); v != "" {
		return v
	}
	return DefaultFPGAIface
}

func resolveFPGADstMAC() [6]byte {
	raw := strings.TrimSpace(os.Getenv(EnvPrismFPGAMAC))
	if raw == "" {
		return defaultFPGADstMAC
	}
	var mac [6]byte
	var parts [6]uint
	n, err := fmt.Sscanf(raw, "%x:%x:%x:%x:%x:%x",
		&parts[0], &parts[1], &parts[2], &parts[3], &parts[4], &parts[5])
	if err != nil || n != 6 {
		return defaultFPGADstMAC
	}
	for i := 0; i < 6; i++ {
		if parts[i] > 0xff {
			return defaultFPGADstMAC
		}
		mac[i] = byte(parts[i])
	}
	return mac
}

// FPGAJob represents a single AEAD encrypt/decrypt job inside a Mode B 0x88B5 frame.
type FPGAJob struct {
	KeyID   uint16
	Alg     uint8
	Decrypt bool
	Nonce   [12]byte
	AAD     []byte
	Data    []byte // Plaintext on Encrypt; Ciphertext (without 16B tag) on Decrypt
	Tag     [16]byte
	Ctx     uint32

	// Populated from FPGA reply frame:
	OutData []byte // Caller-supplied destination slice (len == len(Data))
	OutTag  [16]byte
	Status  uint8
}

func fpgaJobWireSize(aadLen, dataLen int) int {
	pad := (-(aadLen + dataLen)) & 7
	return FPGAJobHeaderLen + aadLen + dataLen + FPGATagLen + pad
}

// EncodeFPGACtrlFrame encodes a 60-byte EtherType 0x88B6 register read/write frame.
func EncodeFPGACtrlFrame(dst *[60]byte, dstMAC, srcMAC [6]byte, op uint8, addr uint16, wval uint32) {
	clear(dst[:])
	copy(dst[0:6], dstMAC[:])
	copy(dst[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], FPGAEtherTypeCtrl)
	binary.BigEndian.PutUint16(dst[14:16], FPGAMagic)
	dst[16] = op
	dst[17] = 0
	binary.BigEndian.PutUint16(dst[18:20], addr)
	binary.BigEndian.PutUint32(dst[20:24], wval)
}

// DecodeFPGACtrlReply validates and extracts a 32-bit register value from an 0x88B6 reply.
func DecodeFPGACtrlReply(rx []byte, wantAddr uint16) (uint32, bool) {
	if len(rx) < 24 {
		return 0, false
	}
	if binary.BigEndian.Uint16(rx[12:14]) != FPGAEtherTypeCtrl ||
		binary.BigEndian.Uint16(rx[14:16]) != FPGAMagic {
		return 0, false
	}
	if (rx[16]&0x80) == 0 || binary.BigEndian.Uint16(rx[18:20]) != wantAddr {
		return 0, false
	}
	return binary.BigEndian.Uint32(rx[20:24]), true
}

// EncodeFPGABatchFrame serializes 1..32 jobs into an EtherType 0x88B5 Mode B frame.
func EncodeFPGABatchFrame(dst []byte, dstMAC, srcMAC [6]byte, batchID uint16, jobs []FPGAJob) (int, error) {
	if len(jobs) == 0 || len(jobs) > FPGAMaxBatchJobs || len(dst) < FPGAMaxFrameLen {
		return 0, ErrInvalidArg
	}
	copy(dst[0:6], dstMAC[:])
	copy(dst[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], FPGAEtherTypeData)
	binary.BigEndian.PutUint16(dst[14:16], FPGAMagic)
	binary.BigEndian.PutUint16(dst[16:18], batchID)
	dst[18] = uint8(len(jobs))
	dst[19] = 0
	dst[20] = 0
	dst[21] = 0

	off := FPGABatchHeaderLen
	for i := range jobs {
		j := &jobs[i]
		wlen := fpgaJobWireSize(len(j.AAD), len(j.Data))
		if off+wlen > FPGAMaxFrameLen {
			return 0, ErrInvalidArg
		}
		op := j.Alg & 0x0f
		if j.Decrypt {
			op |= 0x80
		}
		binary.BigEndian.PutUint16(dst[off+0:off+2], j.KeyID)
		dst[off+2] = op
		dst[off+3] = 0
		binary.BigEndian.PutUint16(dst[off+4:off+6], uint16(len(j.AAD)))
		binary.BigEndian.PutUint16(dst[off+6:off+8], uint16(len(j.Data)))
		copy(dst[off+8:off+20], j.Nonce[:])
		binary.BigEndian.PutUint32(dst[off+20:off+24], j.Ctx)
		off += FPGAJobHeaderLen

		if len(j.AAD) > 0 {
			copy(dst[off:off+len(j.AAD)], j.AAD)
			off += len(j.AAD)
		}
		if len(j.Data) > 0 {
			copy(dst[off:off+len(j.Data)], j.Data)
			off += len(j.Data)
		}
		if j.Decrypt {
			copy(dst[off:off+FPGATagLen], j.Tag[:])
		} else {
			clear(dst[off : off+FPGATagLen])
		}
		off += FPGATagLen

		pad := (-(len(j.AAD) + len(j.Data))) & 7
		if pad > 0 {
			clear(dst[off : off+pad])
			off += pad
		}
	}
	if off < FPGAMinFrameLen {
		clear(dst[off:FPGAMinFrameLen])
		off = FPGAMinFrameLen
	}
	return off, nil
}

// DecodeFPGABatchReply parses an 0x88B5 reply frame into the corresponding jobs slice.
func DecodeFPGABatchReply(rx []byte, jobs []FPGAJob) (batchID uint16, ok bool) {
	if len(rx) < FPGABatchHeaderLen {
		return 0, false
	}
	if binary.BigEndian.Uint16(rx[12:14]) != FPGAEtherTypeData ||
		binary.BigEndian.Uint16(rx[14:16]) != FPGAMagic {
		return 0, false
	}
	if (rx[19]&0x80) == 0 || int(rx[18]) != len(jobs) {
		return 0, false
	}
	batchID = binary.BigEndian.Uint16(rx[16:18])
	off := FPGABatchHeaderLen
	for i := range jobs {
		j := &jobs[i]
		wlen := fpgaJobWireSize(len(j.AAD), len(j.Data))
		if off+wlen > len(rx) {
			return batchID, false
		}
		aadLen := int(binary.BigEndian.Uint16(rx[off+4 : off+6]))
		dataLen := int(binary.BigEndian.Uint16(rx[off+6 : off+8]))
		if aadLen != len(j.AAD) || dataLen != len(j.Data) {
			return batchID, false
		}
		j.Status = rx[off+3]
		dOff := off + FPGAJobHeaderLen + aadLen
		if j.Status == 0 && dataLen > 0 && len(j.OutData) >= dataLen {
			copy(j.OutData[:dataLen], rx[dOff:dOff+dataLen])
		}
		copy(j.OutTag[:], rx[dOff+dataLen:dOff+dataLen+FPGATagLen])
		off += wlen
	}
	return batchID, true
}

// FPGATransport abstracts the raw Ethernet 0x88B5 / 0x88B6 link to Artix-7 XC7A100T.
type FPGATransport interface {
	Iface() string
	SrcMAC() [6]byte
	DstMAC() [6]byte
	CtrlRead(addr uint16) (uint32, error)
	CtrlWrite(addr uint16, val uint32) error
	ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error)
	Close() error
}

// FPGATelemetrySnapshot exposes live Artix-7 Mode B telemetry in GET /zxsec.
type FPGATelemetrySnapshot struct {
	Policy           string   `json:"policy"`
	Available        bool     `json:"available"`
	InCooldown       bool     `json:"in_cooldown"`
	Iface            string   `json:"iface"`
	MagicVerHex      string   `json:"magic_ver,omitempty"`
	CryptoCapHex     string   `json:"crypto_cap,omitempty"`
	ActiveSlots      int64    `json:"active_slots"`
	MaxSlots         int      `json:"max_slots"`
	TotalAllocated   uint64   `json:"total_allocated"`
	TotalReleased    uint64   `json:"total_released"`
	SlotFullFallback uint64   `json:"slot_full_fallbacks"`
	KeyReprograms    uint64   `json:"key_reprograms"`
	TXFrames         uint64   `json:"tx_frames"`
	RXFrames         uint64   `json:"rx_frames"`
	CoalescedFrames  uint64   `json:"coalesced_frames"`
	CoalescedJobs    uint64   `json:"coalesced_jobs"`
	MaxBatchJobs     uint64   `json:"max_batch_jobs"`
	Timeouts         uint64   `json:"timeouts"`
	AESGCM           AlgStats `json:"aes_gcm"`
	ChaCha20Poly1305 AlgStats `json:"chacha20_poly1305"`
}
