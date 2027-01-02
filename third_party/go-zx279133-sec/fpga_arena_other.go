//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

type fpgaArenaDevice struct{}

func openFPGAArenaDevice() (*fpgaArenaDevice, error)                        { return nil, ErrUnavailable }
func (d *fpgaArenaDevice) Close() error                                     { return nil }
func (d *fpgaArenaDevice) MagicVer() uint32                                 { return 0 }
func (d *fpgaArenaDevice) CryptoCap() uint32                                { return 0 }
func (d *fpgaArenaDevice) MaxRecordBytes() int                              { return FPGAMaxSingleJobData }
func (d *fpgaArenaDevice) RingWindow() int                                  { return FPGARingWindow }
func (d *fpgaArenaDevice) TryAcquireSlot() (uint32, []byte, bool)           { return 0, nil, false }
func (d *fpgaArenaDevice) TryAcquireVIPSlot() (uint32, []byte, bool)        { return 0, nil, false }
func (d *fpgaArenaDevice) ReleaseSlot(_ uint32)                             {}
func (d *fpgaArenaDevice) RingActive() bool                                 { return false }
func (d *fpgaArenaDevice) RefreshTelemetry() (uint64, uint64)               { return 0, 0 }
func (d *fpgaArenaDevice) ReadCachedXADC() (uint32, uint32, uint32, uint32, uint32, bool) {
	return 0, 0, 0, 0, 0, false
}
func (d *fpgaArenaDevice) CtrlRead(_ uint16) (uint32, error)                { return 0, ErrUnavailable }
func (d *fpgaArenaDevice) CtrlWrite(_ uint16, _ uint32) error               { return ErrUnavailable }
func (d *fpgaArenaDevice) SetKey(_ uint16, _ uint8, _ bool, _ []byte) error { return ErrUnavailable }
func (d *fpgaArenaDevice) SubmitDescs(_ []fpgaKernelJobDesc) error          { return ErrUnavailable }
func (d *fpgaArenaDevice) SubmitDescsAsync(_ []fpgaKernelJobDesc) (uint32, bool, error) { return 0, false, ErrUnavailable }
func (d *fpgaArenaDevice) ReapDescsAsync(_ uint32, _ []fpgaKernelJobDesc) error { return ErrUnavailable }

type fpgaKernelJobDesc struct {
	AADOff   uint32
	InOff    uint32
	OutOff   uint32
	KeyID    uint16
	AADLen   uint16
	DataLen  uint16
	Alg      uint8
	Decrypt  uint8
	Nonce    [12]byte
	Tag      [16]byte
	Status    uint8
	JobFlags  uint8
	PNOffset  uint8
	Reserved0 uint8
	QuicExpPN uint32
}
