package self_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go"
	"github.com/stretchr/testify/require"
)

type admrlController struct {
	sent, acked, lost atomic.Int64
	stalled           atomic.Bool
}

func (c *admrlController) OnPacketSent(time.Time, int64, int64, int64, bool) { c.sent.Add(1) }
func (c *admrlController) CanSend(int64) bool                                { return !c.stalled.Load() }
func (*admrlController) MaybeExitSlowStart()                                 {}
func (c *admrlController) OnPacketAcked(int64, int64, int64, time.Time)      { c.acked.Add(1) }
func (c *admrlController) OnCongestionEvent(_ int64, n int64, _ int64) {
	if n > 0 {
		c.lost.Add(1)
	}
}
func (*admrlController) OnSpuriousLoss(int64)         {}
func (*admrlController) OnRetransmissionTimeout(bool) {}
func (*admrlController) SetMaxDatagramSize(int64)     {}
func (*admrlController) InSlowStart() bool            { return false }
func (*admrlController) InRecovery() bool             { return false }
func (*admrlController) GetCongestionWindow() int64   { return 38400 }
func (*admrlController) PacingRate() uint64           { return 1000000 }
func (*admrlController) OnAppLimited(int64)           {}

type admrlDropConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (c *admrlDropConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestAdmrlLoopbackControllerExpiryAndLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listener, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{EnableDatagrams: true}))
	require.NoError(t, err)
	defer listener.Close()
	controller := &admrlController{}
	var factories atomic.Int64
	socket := &admrlDropConn{PacketConn: newUDPConnLocalhost(t)}
	conn, err := quic.Dial(ctx, socket, listener.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		EnableDatagrams: true, DisablePathMTUDiscovery: true,
		CongestionControl: func(rtt quic.CongestionRTTStats, mtu int64) quic.CongestionController {
			factories.Add(1)
			require.NotNil(t, rtt)
			require.Positive(t, mtu)
			return controller
		},
	}))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	peer, err := listener.Accept(ctx)
	require.NoError(t, err)
	defer peer.CloseWithError(0, "")
	require.NoError(t, conn.SendDatagram([]byte("warmup")))
	_, err = peer.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.acked.Load() > 0 }, time.Second, time.Millisecond)
	require.Equal(t, int64(1), factories.Load())
	require.Positive(t, controller.sent.Load())

	controller.stalled.Store(true)
	require.NoError(t, conn.SendDatagramDeadline(ctx, []byte("stale"), time.Now().Add(30*time.Millisecond)))
	time.Sleep(80 * time.Millisecond)
	controller.stalled.Store(false)
	require.NoError(t, peer.SendDatagram([]byte("wake")))
	require.NoError(t, conn.SendDatagram([]byte("fresh")))
	data, err := peer.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, "fresh", string(data))
	require.Equal(t, uint64(1), conn.ConnectionStats().DatagramsExpired)

	socket.drop.Store(true)
	for range 8 {
		require.NoError(t, conn.SendDatagram(make([]byte, 1000)))
	}
	require.Eventually(t, func() bool { return conn.ConnectionStats().PacketsSent > 12 }, time.Second, time.Millisecond)
	socket.drop.Store(false)
	for range 8 {
		require.NoError(t, conn.SendDatagram([]byte("after loss")))
		time.Sleep(10 * time.Millisecond)
	}
	require.Eventually(t, func() bool { return controller.lost.Load() > 0 }, 2*time.Second, time.Millisecond)
	stats := conn.ConnectionStats()
	require.Positive(t, stats.PacketsLost)
	require.Positive(t, stats.BytesLost)
	require.Equal(t, uint64(controller.lost.Load()), stats.PacketsLost)
}
