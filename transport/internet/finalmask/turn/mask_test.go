package turn

import (
	"context"
	"testing"
	"time"

	xnet "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/stretchr/testify/require"
)

func TestMaskDial(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	fm := internet.NewFinalMask(nil, []internet.UDPMask{cfg}, nil)
	conn, err := fm.DialUDP(context.Background(), dest)
	require.NoError(t, err)
	defer conn.Close()

	wrapped, ok := conn.(*xnet.PacketConnWrapper)
	require.True(t, ok)
	require.NotNil(t, wrapped.Dest)

	_, err = wrapped.Write([]byte("via mask"))
	require.NoError(t, err)
	require.NoError(t, wrapped.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 2048)
	n, err := wrapped.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "via mask", string(buf[:n]))
}
