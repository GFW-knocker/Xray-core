package quic

import (
	"context"
	"time"

	xctx "github.com/GFW-knocker/Xray-core/common/ctx"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol/tls/cert"
	"github.com/GFW-knocker/Xray-core/common/signal/done"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
	"github.com/GFW-knocker/quic-go"
)

// Listener is an internet.Listener that listens for TCP connections.
type Listener struct {
	ctx        context.Context
	quicParams *internet.QuicParams
	rawConn    net.PacketConn
	tr         *quic.Transport
	listener   *quic.Listener
	done       *done.Instance
	addConn    internet.ConnHandler
}

func (l *Listener) acceptStreams(conn *quic.Conn) {
	ctx, cancel := xctx.ContextWithParents(l.ctx, conn.Context())
	defer cancel()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			errors.LogInfoInner(context.Background(), err, "failed to accept stream")
			select {
			case <-conn.Context().Done():
				return
			case <-l.done.Wait():
				if err := conn.CloseWithError(0, ""); err != nil {
					errors.LogInfoInner(context.Background(), err, "failed to close connection")
				}
				return
			default:
				time.Sleep(time.Second)
				continue
			}
		}

		conn := &interConn{
			stream: stream,
			local:  conn.LocalAddr(),
			remote: conn.RemoteAddr(),
		}

		l.addConn(ctx, conn)
	}
}

func (l *Listener) keepAccepting() {
	for {
		conn, err := l.listener.Accept(context.Background())
		if err != nil {
			errors.LogInfoInner(context.Background(), err, "failed to accept QUIC connection")
			if l.done.Done() {
				break
			}
			time.Sleep(time.Second)
			continue
		}
		useCongestion(conn, l.quicParams)
		go l.acceptStreams(conn)
	}
}

// Addr implements internet.Listener.Addr.
func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// Close implements internet.Listener.Close.
func (l *Listener) Close() error {
	l.done.Close()
	l.listener.Close()
	// socket first: it ends the transport's read loop, which Transport.Close
	// waits for, and tears down every connection still open on it
	l.rawConn.Close()
	l.tr.Close()
	return nil
}

// Listen creates a new Listener based on configurations.
func Listen(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("domain address is not allows for listening quic")
	}

	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		ct, _ := cert.MustGenerate(nil, cert.DNSNames(internalDomain), cert.CommonName(internalDomain))
		internalCert := tls.ParseCertificate(ct)
		// generated in memory, so there is nothing to hot-reload and no need
		// for a reload goroutine
		internalCert.OneTimeLoading = true
		tlsConfig = &tls.Config{
			Certificate: []*tls.Certificate{internalCert},
		}
	}

	config := streamSettings.ProtocolSettings.(*Config)
	listenAddr := &net.UDPAddr{
		IP:   address.IP(),
		Port: int(port),
	}
	// The masks wrap the socket, so the transport's own header and encryption
	// still go on first and the masks act on what goes out.
	rawConn, err := streamSettings.FinalMask.ListenUDP(ctx, listenAddr)
	if err != nil {
		return nil, err
	}

	quicConfig := &quic.Config{
		KeepAlivePeriod:       0,
		HandshakeIdleTimeout:  time.Second * 8,
		MaxIdleTimeout:        time.Second * 300,
		MaxIncomingStreams:    32,
		MaxIncomingUniStreams: -1,
	}

	conn, err := wrapSysConn(rawConn, config)
	if err != nil {
		// conn is nil here
		rawConn.Close()
		return nil, err
	}
	tr := &quic.Transport{
		ConnectionIDLength: 12,
		Conn:               conn,
	}
	qListener, err := tr.Listen(tlsConfig.GetTLSConfig(), quicConfig)
	if err != nil {
		conn.Close()
		tr.Close()
		return nil, err
	}

	listener := &Listener{
		ctx:        ctx,
		quicParams: streamSettings.QuicParams,
		done:       done.New(),
		rawConn:    conn,
		tr:         tr,
		listener:   qListener,
		addConn:    handler,
	}

	go listener.keepAccepting()

	return listener, nil
}
