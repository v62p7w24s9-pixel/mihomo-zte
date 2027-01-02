// SPDX-License-Identifier: MIT
package handshake

import (
	"crypto/cipher"
	"github.com/metacubex/tls"

	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/wire"
	"github.com/metacubex/quic-go/qlog"

	"zte/zx279133sec"
)

// SinglePassShortHeaderSealer is implemented by *updatableAEAD when Artix-7
// v3.0 single-pass RFC 9001 §5.4 Header Protection + AEAD offload is online.
type SinglePassShortHeaderSealer interface {
	ProtectSinglePass(raw []byte, pn protocol.PacketNumber, payloadOffset, pnLen protocol.ByteCount) ([]byte, bool)
}

// SinglePassShortHeaderOpener is implemented by *updatableAEAD when Artix-7
// v3.0 single-pass RFC 9001 §5.4 Header Unprotect + PN Decode + AEAD Open is online.
type SinglePassShortHeaderOpener interface {
	TryOpenSinglePass(data []byte, connIDLen int, rcvTime monotime.Time) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error, bool)
}

func create1RTTHWFallbackAEAD(suite cipherSuite, trafficSecret []byte, v protocol.Version) cipher.AEAD {
	keyLabel := hkdfLabelKeyV1
	ivLabel := hkdfLabelIVV1
	if v == protocol.Version2 {
		keyLabel = hkdfLabelKeyV2
		ivLabel = hkdfLabelIVV2
	}
	key := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, keyLabel, suite.KeyLen)
	iv := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, ivLabel, suite.IVLen())

	var (
		aead cipher.AEAD
		err  error
	)
	switch suite.ID {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384:
		aead, err = zx279133sec.FastNewAESGCM(key)
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		aead, err = zx279133sec.FastNewChaCha20Poly1305(key)
	}
	if err != nil || aead == nil {
		return suite.AEAD(key, iv)
	}
	ret := &xorNonceAEAD{aead: aead}
	copy(ret.nonceMask[:], iv)
	return ret
}

func closeXorAEAD(a cipher.AEAD) {
	if x, ok := a.(*xorNonceAEAD); ok && x != nil {
		zx279133sec.CloseAEAD(x.aead)
	} else {
		zx279133sec.CloseAEAD(a)
	}
}

func newFPGAQUIC1RTT(suite cipherSuite, trafficSecret, hpKey []byte, v protocol.Version) *zx279133sec.FPGAQUIC1RTTContext {
	if len(trafficSecret) == 0 || len(hpKey) == 0 || !zx279133sec.FPGAAvailable() {
		return nil
	}
	var alg uint8
	switch suite.ID {
	case tls.TLS_AES_128_GCM_SHA256:
		alg = zx279133sec.FPGAAlgAES128GCM
	case tls.TLS_AES_256_GCM_SHA384:
		alg = zx279133sec.FPGAAlgAES256GCM
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		alg = zx279133sec.FPGAAlgChaCha20Poly1305
	default:
		return nil
	}
	keyLabel := hkdfLabelKeyV1
	ivLabel := hkdfLabelIVV1
	if v == protocol.Version2 {
		keyLabel = hkdfLabelKeyV2
		ivLabel = hkdfLabelIVV2
	}
	key := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, keyLabel, suite.KeyLen)
	iv := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, ivLabel, suite.IVLen())

	ctx, err := zx279133sec.NewQUIC1RTTContext(alg, key, hpKey, iv)
	if err != nil || ctx == nil || !ctx.HasHardware() {
		if ctx != nil {
			_ = ctx.Close()
		}
		return nil
	}
	return ctx
}

func (a *updatableAEAD) setRcvHW(ctx *zx279133sec.FPGAQUIC1RTTContext) {
	if old := a.rcvHW.Swap(ctx); old != nil {
		_ = old.Close()
	}
}

func (a *updatableAEAD) setSendHW(ctx *zx279133sec.FPGAQUIC1RTTContext) {
	if old := a.sendHW.Swap(ctx); old != nil {
		_ = old.Close()
	}
}

func (a *updatableAEAD) CloseHW() {
	a.setRcvHW(nil)
	a.setSendHW(nil)
	closeXorAEAD(a.prevRcvAEAD)
	closeXorAEAD(a.rcvAEAD)
	closeXorAEAD(a.sendAEAD)
	closeXorAEAD(a.nextRcvAEAD)
	closeXorAEAD(a.nextSendAEAD)
}

func (a *updatableAEAD) ProtectSinglePass(raw []byte, pn protocol.PacketNumber, payloadOffset, pnLen protocol.ByteCount) ([]byte, bool) {
	hw := a.sendHW.Load()
	if hw == nil || !hw.HasHardware() || payloadOffset <= pnLen || int(payloadOffset) > len(raw) {
		return nil, false
	}
	pnOff := int(payloadOffset - pnLen)
	out, err := hw.ProtectPacket(raw[:0], raw[:payloadOffset], raw[payloadOffset:], pnOff, uint64(pn))
	if err != nil {
		return nil, false
	}
	if a.firstSentWithCurrentKey == protocol.InvalidPacketNumber {
		a.firstSentWithCurrentKey = pn
	}
	if a.firstPacketNumber == protocol.InvalidPacketNumber {
		a.firstPacketNumber = pn
	}
	a.numSentWithCurrentKey++
	return out, true
}

func (a *updatableAEAD) TryOpenSinglePass(data []byte, connIDLen int, rcvTime monotime.Time) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error, bool) {
	if a.prevRcvAEAD != nil && !a.prevRcvAEADExpiry.IsZero() && rcvTime.After(a.prevRcvAEADExpiry) {
		closeXorAEAD(a.prevRcvAEAD)
		a.prevRcvAEAD = nil
		a.prevRcvAEADExpiry = 0
		if a.qlogger != nil {
			a.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeClient1RTT, KeyPhase: a.keyPhase - 1})
			a.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeServer1RTT, KeyPhase: a.keyPhase - 1})
		}
	}
	hw := a.rcvHW.Load()
	pnOff := 1 + connIDLen
	if hw == nil || !hw.HasHardware() || len(data) < pnOff+20 || len(data)-16 > len(a.hwScratch) {
		return 0, 0, 0, nil, nil, false
	}
	expPN := uint64(0)
	if a.highestRcvdPN >= 0 {
		expPN = uint64(a.highestRcvdPN + 1)
	}
	hdr, pt, recPN, err := hw.UnprotectPacket(a.hwScratch[:0], data, pnOff, expPN)
	if err != nil {
		// Leave data untouched so standard unpackShortHeaderPacket handles KeyUpdate rollover or AEADLimitReached
		return 0, 0, 0, nil, nil, false
	}
	l, _, pnLen, kp, parseErr := wire.ParseShortHeader(hdr, connIDLen)
	if (parseErr != nil && parseErr != wire.ErrInvalidReservedBits) || kp != a.keyPhase.Bit() || l != len(hdr) {
		return 0, 0, 0, nil, nil, false
	}
	copy(data[:l], hdr)
	copy(data[l:l+len(pt)], pt)
	pn := protocol.PacketNumber(recPN)
	a.numRcvdWithCurrentKey++
	if a.firstRcvdWithCurrentKey == protocol.InvalidPacketNumber {
		if a.keyPhase > 0 {
			a.startKeyDropTimer(rcvTime)
		}
		a.firstRcvdWithCurrentKey = pn
	}
	if pn > a.highestRcvdPN {
		a.highestRcvdPN = pn
	}
	return pn, pnLen, kp, data[l : l+len(pt)], parseErr, true
}
