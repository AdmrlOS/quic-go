package self_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

type admrlController struct {
	sent, acked, lost atomic.Int64
	stalled           atomic.Bool
	inFlight          atomic.Int64 // bytes the stack still counts in flight
}

func (c *admrlController) OnPacketSent(_ time.Time, inFlight, _, _ int64, _ bool) {
	c.inFlight.Store(inFlight)
	c.sent.Add(1)
}
func (c *admrlController) CanSend(int64) bool { return !c.stalled.Load() }
func (*admrlController) MaybeExitSlowStart()  {}
func (c *admrlController) OnPacketAcked(_, n, prior int64, _ time.Time) {
	c.inFlight.Store(prior - n)
	c.acked.Add(1)
}

func (c *admrlController) OnCongestionEvent(_ int64, n int64, prior int64) {
	if n > 0 {
		c.inFlight.Store(prior - n)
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
	// holdBulk (ns) is consumed by the next bulk write and models a send queue
	// that writes later than it packetizes.
	holdBulk atomic.Int64
	dropped  atomic.Int64
	// droppedBulk counts dropped packets large enough to carry a 1000 byte datagram.
	droppedBulk atomic.Int64
}

func (c *admrlDropConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 1000 {
		if d := c.holdBulk.Swap(0); d > 0 {
			time.Sleep(time.Duration(d))
		}
	}
	if c.drop.Load() {
		c.dropped.Add(1)
		if len(p) >= 1000 {
			c.droppedBulk.Add(1)
		}
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestAdmrlAckFrequencyControllerExpiryAndLoss(t *testing.T) {
	runAdmrlLoopbackControllerExpiryAndLoss(t, admrlFixture{ackFrequency: true})
}

func TestAdmrlLoopbackControllerExpiryAndLoss(t *testing.T) {
	runAdmrlLoopbackControllerExpiryAndLoss(t, admrlFixture{})
}

// The send queue writes after packetization: a held first write must not let the
// test stop dropping before the socket has swallowed the datagrams.
func TestAdmrlLoopbackLossWhenSocketWritesLag(t *testing.T) {
	runAdmrlLoopbackControllerExpiryAndLoss(t, admrlFixture{holdBulkWrite: 5 * time.Millisecond})
}

// An unacknowledged packet in flight arms PTO; probes ignore the controller.
func TestAdmrlLoopbackExpiryWithPacketLostInFlight(t *testing.T) {
	runAdmrlLoopbackControllerExpiryAndLoss(t, admrlFixture{lostInFlight: true})
}

type admrlFixture struct {
	ackFrequency  bool
	holdBulkWrite time.Duration
	lostInFlight  bool
}

func runAdmrlLoopbackControllerExpiryAndLoss(t *testing.T, fx admrlFixture) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listener, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{EnableDatagrams: true, EnableAckFrequency: fx.ackFrequency}))
	require.NoError(t, err)
	defer listener.Close()
	controller := &admrlController{}
	var factories atomic.Int64
	socket := &admrlDropConn{PacketConn: newUDPConnLocalhost(t)}
	conn, err := quic.Dial(ctx, socket, listener.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		EnableDatagrams: true, DisablePathMTUDiscovery: true, EnableAckFrequency: fx.ackFrequency,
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

	if fx.lostInFlight {
		socket.drop.Store(true)
		require.NoError(t, conn.SendDatagram([]byte("lost in flight")))
		require.Eventually(t, func() bool { return socket.dropped.Load() > 0 }, time.Second, time.Millisecond)
		socket.drop.Store(false)
	}
	// QUIC probes (PTO) ignore the controller, so an ack-eliciting packet still in
	// flight (e.g. one whose ACK the peer delays by max_ack_delay) can carry the
	// stalled datagram out before its deadline. Start the stall only once nothing
	// is in flight, so the datagram can leave only through the stalled controller.
	require.Eventually(t, func() bool { return controller.inFlight.Load() == 0 }, 2*time.Second, time.Millisecond)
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

	socket.holdBulk.Store(int64(fx.holdBulkWrite))
	socket.drop.Store(true)
	for range 8 {
		require.NoError(t, conn.SendDatagram(make([]byte, 1000)))
	}
	// ConnectionStats().PacketsSent counts packetization, which precedes the send
	// queue's socket write; stop dropping only once the socket has swallowed all 8.
	require.Eventually(t, func() bool { return socket.droppedBulk.Load() >= 8 }, time.Second, time.Millisecond)
	socket.drop.Store(false)
	// Probe timeout (PTO) removes the oldest outstanding packets from flight without
	// reporting them to the controller or loss stats, so the packets that reveal
	// the gap must be acknowledged well inside the PTO of the dropped ones. Pace on
	// acknowledgement rather than fixed 10 ms sleeps, which left only a few ms of
	// margin before the PTO.
	for range 8 {
		acked := controller.acked.Load()
		require.NoError(t, conn.SendDatagram([]byte("after loss")))
		require.Eventually(t, func() bool { return controller.acked.Load() > acked }, time.Second, 100*time.Microsecond)
	}
	require.Eventually(t, func() bool { return controller.lost.Load() > 0 }, 2*time.Second, time.Millisecond)
	stats := conn.ConnectionStats()
	require.Positive(t, stats.PacketsLost)
	require.Positive(t, stats.BytesLost)
	require.Equal(t, uint64(controller.lost.Load()), stats.PacketsLost)
}
