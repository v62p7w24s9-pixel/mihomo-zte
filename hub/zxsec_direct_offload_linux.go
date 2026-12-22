//go:build linux

// SPDX-License-Identifier: MIT
package hub

import (
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"zte/zx279133sec"
)

const directOffloadPlatformSupported = true

type linuxNFTBatchConn struct {
	conn *netlink.Conn
}

func openDefaultNFTTransport() (nftBatchTransport, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	return &linuxNFTBatchConn{conn: c}, nil
}

func openDefaultNPUTransport() (npuBatchTransport, error) {
	return zx279133sec.OpenNPUCtlDirect()
}

func (c *linuxNFTBatchConn) ExecuteBatch(msgs []netlink.Message) error {
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer func() {
		_ = c.conn.SetDeadline(time.Time{})
	}()

	if _, err := c.conn.SendMessages(msgs); err != nil {
		return err
	}
	_, err := c.conn.Receive()
	return err
}

func (c *linuxNFTBatchConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}
