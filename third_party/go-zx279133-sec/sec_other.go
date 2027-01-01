//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

type Device struct {
	info Info
}

func DefaultDevice() (*Device, error)      { return nil, ErrUnavailable }
func AcquirePoolDevice() (*Device, error)  { return nil, ErrUnavailable }
func DefaultPoolQueueIDs() []uint32        { return nil }
func OpenDevice(_ uint32) (*Device, error) { return nil, ErrUnavailable }
func (d *Device) Info() Info {
	if d == nil {
		return Info{}
	}
	return d.info
}
func (d *Device) Close() error                                         { return nil }
func (d *Device) TryAcquireSlot() (slotOff uint32, buf []byte, ok bool) { return 0, nil, false }
func (d *Device) ReleaseSlot(_ uint32)                                 {}
func (d *Device) AllocSession(uint32, []byte) (uint32, error) {
	return 0, ErrUnavailable
}
func (d *Device) FreeSession(uint32) error { return nil }
func (d *Device) SubmitOne(op *Op) error {
	if op == nil {
		return ErrInvalidArg
	}
	return ErrUnavailable
}
func (d *Device) SubmitCoalesced(op *Op) error {
	return d.SubmitOne(op)
}
func (d *Device) SubmitBatch(ops []Op) (bool, error) {
	if len(ops) == 0 || len(ops) > MaxBatch {
		return false, ErrInvalidArg
	}
	return false, ErrUnavailable
}
func (d *Device) SubmitArenaBatch(_ uint32, count uint32) (bool, error) {
	if count == 0 || count > MaxBatch {
		return false, ErrInvalidArg
	}
	return false, ErrUnavailable
}

func NewAESGCM(key []byte) (cipher.AEAD, error) {
	return NewAESGCMWithThreshold(key, DefaultMinHWBytes)
}

func NewAESGCMWithThreshold(key []byte, _ int) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func NewAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	return NewAESCCMWithThreshold(key, tagSize, DefaultMinHWBytes)
}

func NewAESCCMWithThreshold(key []byte, tagSize, _ int) (cipher.AEAD, error) {
	return newSoftwareAESCCM(key, tagSize)
}

func NewAESCTR(key, iv []byte) (cipher.Stream, error) {
	return NewAESCTRWithThreshold(key, iv, DefaultMinHWBytes)
}

func NewAESCTRWithThreshold(key, iv []byte, _ int) (cipher.Stream, error) {
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidArg
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(blk, iv), nil
}

func NewAESCBCEncrypter(key, iv []byte) (CBCMode, error) {
	return NewAESCBCWithThreshold(key, iv, false, DefaultMinHWBytes)
}

func NewAESCBCDecrypter(key, iv []byte) (CBCMode, error) {
	return NewAESCBCWithThreshold(key, iv, true, DefaultMinHWBytes)
}

func NewAESCBCWithThreshold(key, iv []byte, decrypt bool, _ int) (CBCMode, error) {
	return newSoftwareCBC(key, iv, decrypt)
}

func NewAESECB(key []byte) (ECBMode, error) {
	return NewAESECBWithThreshold(key, DefaultMinHWBytes)
}

func NewAESECBWithThreshold(key []byte, _ int) (ECBMode, error) {
	return newSoftwareAESECB(key)
}

func NewHMACSHA256(key []byte) (hash.Hash, error) {
	return NewHMACSHA256WithThreshold(key, DefaultMinHWBytes)
}

func NewHMACSHA256WithThreshold(key []byte, _ int) (hash.Hash, error) {
	return hmac.New(sha256.New, key), nil
}
