package tls

import (
	"context"
	"sync"
	"syscall"
	"time"

	"github.com/GFW-knocker/Xray-core/common/crypto"
	"github.com/GFW-knocker/Xray-core/common/dice"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	utls "github.com/refraction-networking/utls"
)

// Methods of SniSpoof.
const (
	SpoofGhost = "ghost"
	SpoofDecoy = "decoy"
)

// spoofPlan is how to send one ClientHello.
type spoofPlan interface {
	// matches reports whether p is the record that the plan was made for.
	matches(p []byte) bool
	// send sends p. fresh is true if nothing was sent when it fails.
	send(c *spoofConn, p []byte) (fresh bool, err error)
}

// spoofConn sends the ClientHello by the config's "sniSpoof". All other writes go
// straight to the socket.
type spoofConn struct {
	net.Conn
	raw syscall.RawConn
	ctx context.Context
	opt *SniSpoof
	sni string // picked from opt.Sni

	sockopt *internet.SocketConfig

	prepareOnce sync.Once
	prepareErr  error
	plan        spoofPlan // nil once the ClientHello is sent
}

// SpoofSNI wraps conn for UClient when the config has "sniSpoof". It closes conn
// when it returns an error.
func (c *Config) SpoofSNI(ctx context.Context, conn net.Conn, sockopt *internet.SocketConfig) (net.Conn, error) {
	opt := c.GetSniSpoof()
	if opt == nil || len(opt.Sni) == 0 {
		return conn, nil
	}
	var raw syscall.RawConn
	if tcp, ok := conn.(*net.TCPConn); ok {
		raw, _ = tcp.SyscallConn()
	}
	if raw == nil {
		// a proxy chain or a mask
		err := errors.New("sniSpoof: not a direct TCP connection")
		if opt.Strict {
			conn.Close()
			return nil, err
		}
		errors.LogWarningInner(ctx, err, "sniSpoof: the real server name is sent to ", conn.RemoteAddr())
		return conn, nil
	}
	return &spoofConn{Conn: conn, raw: raw, ctx: ctx, opt: opt, sni: opt.Sni[dice.Roll(len(opt.Sni))], sockopt: sockopt}, nil
}

// RawConn and Splice let XTLS and splice reach the socket (internet.TcpMaskConn).
func (c *spoofConn) RawConn() net.Conn { return c.Conn }

func (c *spoofConn) Splice() bool { return true }

// prepare shapes the ClientHello of u, before its handshake.
func (c *spoofConn) prepare(u *utls.UConn) error {
	c.prepareOnce.Do(func() {
		if err := u.BuildHandshakeState(); err != nil {
			c.prepareErr = err
			return
		}
		extensions := u.Extensions
		var plan spoofPlan
		var err error
		if c.opt.Method == SpoofDecoy {
			plan, err = c.planDecoy(u)
		} else {
			plan, err = planGhost(u, c.sni)
		}
		if err != nil {
			u.Extensions = extensions // the handshake builds the hello again
			c.prepareErr = c.unspoofed(err)
			return
		}
		c.plan = plan
	})
	return c.prepareErr
}

// unspoofed handles a ClientHello that can't be spoofed: an error if strict,
// else it goes out as it is.
func (c *spoofConn) unspoofed(err error) error {
	if c.opt.Strict {
		return errors.New("sniSpoof: strict, not connecting to ", c.RemoteAddr()).Base(err)
	}
	errors.LogWarningInner(c.ctx, err, "sniSpoof: the real server name is sent to ", c.RemoteAddr())
	return nil
}

// Write is never called concurrently before the handshake completes.
func (c *spoofConn) Write(p []byte) (int, error) {
	plan := c.plan
	if plan == nil {
		return c.Conn.Write(p)
	}
	c.plan = nil
	if !plan.matches(p) {
		if err := c.unspoofed(errors.New("unexpected first write of ", len(p), " bytes")); err != nil {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	if fresh, err := plan.send(c, p); err != nil {
		if !fresh {
			return 0, errors.New("sniSpoof: failed to send to ", c.RemoteAddr()).Base(err)
		}
		if err := c.unspoofed(err); err != nil {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	errors.LogInfo(c.ctx, "sniSpoof: used ", c.sni, " for ", c.RemoteAddr())
	return len(p), nil
}

// pause waits "delay", or fails when the dial is given up.
func (c *spoofConn) pause() error {
	delay := time.Duration(crypto.RandBetween(int64(c.opt.DelayMin), int64(c.opt.DelayMax)+1)) * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
}
