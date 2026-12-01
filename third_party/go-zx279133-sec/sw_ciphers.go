// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

// swCBCMode wraps stdlib cipher.BlockMode with SetIV and thread-safe StatelessCBC.
type swCBCMode struct {
	block   cipher.Block
	decrypt bool
	iv      [aes.BlockSize]byte
}

// NewSoftwareAESCBCEncrypter creates a pure-Go AES-CBC encrypter implementing CBCMode + StatelessCBC.
func NewSoftwareAESCBCEncrypter(key, iv []byte) (CBCMode, error) {
	return newSoftwareCBC(key, iv, false)
}

// NewSoftwareAESCBCDecrypter creates a pure-Go AES-CBC decrypter implementing CBCMode + StatelessCBC.
func NewSoftwareAESCBCDecrypter(key, iv []byte) (CBCMode, error) {
	return newSoftwareCBC(key, iv, true)
}

func newSoftwareCBC(key, iv []byte, decrypt bool) (CBCMode, error) {
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidArg
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	m := &swCBCMode{
		block:   blk,
		decrypt: decrypt,
	}
	copy(m.iv[:], iv)
	return m, nil
}

func (m *swCBCMode) BlockSize() int { return aes.BlockSize }

func (m *swCBCMode) SetIV(iv []byte) {
	if len(iv) != aes.BlockSize {
		panic("zx279133sec: incorrect IV length given to CBC")
	}
	copy(m.iv[:], iv)
}

func (m *swCBCMode) CryptBlocks(dst, src []byte) {
	if len(src) == 0 {
		return
	}
	if len(src)%aes.BlockSize != 0 {
		panic("zx279133sec: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	var nextIV [aes.BlockSize]byte
	if m.decrypt {
		copy(nextIV[:], src[len(src)-aes.BlockSize:])
		cipher.NewCBCDecrypter(m.block, m.iv[:]).CryptBlocks(dst, src)
		m.iv = nextIV
	} else {
		cipher.NewCBCEncrypter(m.block, m.iv[:]).CryptBlocks(dst, src)
		copy(m.iv[:], dst[len(src)-aes.BlockSize:len(src)])
	}
}

func (m *swCBCMode) CryptWithIV(dst, src, iv []byte) {
	if len(iv) != aes.BlockSize {
		panic("zx279133sec: incorrect IV length given to CBC")
	}
	if len(src) == 0 {
		return
	}
	if m.decrypt {
		cipher.NewCBCDecrypter(m.block, iv).CryptBlocks(dst, src)
	} else {
		cipher.NewCBCEncrypter(m.block, iv).CryptBlocks(dst, src)
	}
}

// addCounterBE128 adds blocks to a 128-bit big-endian CTR counter in place.
func addCounterBE128(ctr *[aes.BlockSize]byte, blocks uint64) {
	lo := binary.BigEndian.Uint64(ctr[8:16])
	newLo := lo + blocks
	binary.BigEndian.PutUint64(ctr[8:16], newLo)
	if newLo < lo {
		hi := binary.BigEndian.Uint64(ctr[0:8])
		binary.BigEndian.PutUint64(ctr[0:8], hi+1)
	}
}

// ECBMode provides multi-block ECB encryption/decryption with deterministic session cleanup.
type ECBMode interface {
	BlockSize() int
	EncryptBlocks(dst, src []byte)
	DecryptBlocks(dst, src []byte)
	Close() error
}

// swAESECB implements software multi-block AES-ECB for fallback and non-Linux hosts.
type swAESECB struct {
	block cipher.Block
}

func newSoftwareAESECB(key []byte) (*swAESECB, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &swAESECB{block: blk}, nil
}

func (e *swAESECB) BlockSize() int { return aes.BlockSize }

func (e *swAESECB) EncryptBlocks(dst, src []byte) {
	if len(src)%aes.BlockSize != 0 {
		panic("zx279133sec: ECB input not full blocks")
	}
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	for off := 0; off < len(src); off += aes.BlockSize {
		e.block.Encrypt(dst[off:off+aes.BlockSize], src[off:off+aes.BlockSize])
	}
}

func (e *swAESECB) DecryptBlocks(dst, src []byte) {
	if len(src)%aes.BlockSize != 0 {
		panic("zx279133sec: ECB input not full blocks")
	}
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	for off := 0; off < len(src); off += aes.BlockSize {
		e.block.Decrypt(dst[off:off+aes.BlockSize], src[off:off+aes.BlockSize])
	}
}

func (e *swAESECB) Close() error { return nil }
