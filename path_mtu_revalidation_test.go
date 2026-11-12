package quic

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/mocks"
	mockackhandler "github.com/quic-go/quic-go/internal/mocks/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRevalidatePathMTURequest(t *testing.T) {
	c := &Conn{sendingScheduled: make(chan struct{}, 1), rttStats: &utils.RTTStats{}, config: &Config{}}
	c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1400, 1452, nil)
	c.RevalidatePathMTU()
	select {
	case <-c.sendingScheduled:
	default:
		t.Fatal("request did not wake connection")
	}
	c.applyPathMTURevalidation()
	if got := c.mtuDiscoverer.CurrentSize(); got != protocol.MinInitialPacketSize {
		t.Fatalf("MTU=%d", got)
	}
	if c.pathMTURevalidation.Load() {
		t.Fatal("request not consumed")
	}
}

func newBlackholeTestConn() *Conn {
	c := &Conn{rttStats: &utils.RTTStats{}, handshakeConfirmed: true}
	c.rttStats.UpdateRTT(20*time.Millisecond, 0)
	c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1400, 1452, nil)
	c.noteSentPacketSizeForMTU(1, 1400, false, false)
	return c
}

// A stalled run loop fires consecutive timeouts back to back. They carry no
// information about the path, because the probes sent after the first one
// never had a chance to be acknowledged.
func TestMTUBlackholeIgnoresBackToBackTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	if c.noteLossDetectionTimeoutForMTU(now) {
		t.Fatal("revalidated after first timeout")
	}
	if c.noteLossDetectionTimeoutForMTU(now.Add(4 * time.Millisecond)) {
		t.Fatal("revalidated on a timeout earlier than one RTT after the previous one")
	}
}

func TestMTUBlackholeDetectsSpacedTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	if c.noteLossDetectionTimeoutForMTU(now) {
		t.Fatal("revalidated after first timeout")
	}
	if !c.noteLossDetectionTimeoutForMTU(now.Add(60 * time.Millisecond)) {
		t.Fatal("did not revalidate after two timeouts separated by more than an RTT")
	}
}

func TestMTUBlackholeAckResetsTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	c.noteLossDetectionTimeoutForMTU(now)
	c.mtuBlackholeTimeouts, c.mtuBlackholeLastTimeout = 0, 0 // what an ACK of a 1-RTT packet does
	if c.noteLossDetectionTimeoutForMTU(now.Add(60 * time.Millisecond)) {
		t.Fatal("revalidated although an ACK intervened")
	}
}

// Timeouts caused by an outstanding small packet (for example a tail PING) say
// nothing about the path MTU, even if they repeat.
func TestMTUBlackholeIgnoresTimeoutsWithoutLargeUnackedPackets(t *testing.T) {
	c := newBlackholeTestConn()
	c.mtuLargePacketSinceAck = false
	c.noteSentPacketSizeForMTU(2, 33, false, false)
	c.noteSentPacketSizeForMTU(3, 1450, true, false) // MTU probes are expected to be lost
	now := monotime.Now()
	for i := range 5 {
		if c.noteLossDetectionTimeoutForMTU(now.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("revalidated on timeout %d without a large unacknowledged packet", i+1)
		}
	}
}

// newBlackholeAckTestConn returns a client connection that discovered a path MTU above
// the base size, and has sent large non-probe packets 10 to 12 that are not yet acknowledged.
func newBlackholeAckTestConn(t *testing.T) (*testConnection, monotime.Time) {
	t.Helper()
	mockCtrl := gomock.NewController(t)
	sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, &Config{}, false,
		connectionOptRTT(20*time.Millisecond),
		connectionOptSentPacketHandler(sph),
		connectionOptCryptoSetup(cs),
		connectionOptHandshakeConfirmed(),
	)
	sph.EXPECT().SentPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	sph.EXPECT().SetMaxDatagramSize(gomock.Any()).AnyTimes()
	sph.EXPECT().ReceivedAck(gomock.Any(), protocol.Encryption1RTT, gomock.Any()).Return(true, nil).AnyTimes()
	cs.EXPECT().SetLargest1RTTAcked(gomock.Any()).AnyTimes()

	now := monotime.Now()
	ping, _ := tc.conn.mtuDiscoverer.GetPing(now)
	ping.Handler.OnAcked(ping.Frame)
	mtu := tc.conn.mtuDiscoverer.CurrentSize()
	require.Greater(t, mtu, protocol.ByteCount(protocol.MinInitialPacketSize))
	tc.conn.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(mtu)))

	for pn := protocol.PacketNumber(10); pn <= 12; pn++ {
		tc.conn.registerPackedShortHeaderPacket(shortHeaderPacket{
			PacketNumber: pn,
			Frames:       []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
			Length:       mtu,
		}, protocol.ECNNon, now)
	}
	return tc, now
}

// triggerBlackholeRevalidation runs the run loop's handling of two loss detection timeouts.
func triggerBlackholeRevalidation(t *testing.T, tc *testConnection, now monotime.Time) {
	t.Helper()
	var revalidated bool
	for _, d := range []time.Duration{0, 60 * time.Millisecond} {
		// what the run loop does on a loss detection timeout
		if tc.conn.noteLossDetectionTimeoutForMTU(now.Add(d)) {
			tc.conn.revalidatePathMTUForBlackhole()
			revalidated = true
		}
	}
	require.True(t, revalidated)
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), tc.conn.mtuDiscoverer.CurrentSize())
}

// Two loss detection timeouts can also be caused by delayed ACKs (for example on a busy host).
// If a large packet sent before the revalidation is acknowledged afterwards, the path carried it,
// and the revalidation was spurious: the previous path MTU is restored.
func TestMTUBlackholeRevalidationUndoneByAckOfLargePacket(t *testing.T) {
	tc, now := newBlackholeAckTestConn(t)
	mtu := tc.conn.mtuDiscoverer.CurrentSize()
	triggerBlackholeRevalidation(t, tc, now)

	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 10, Largest: 12}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(80*time.Millisecond)))
	require.Equal(t, mtu, tc.conn.mtuDiscoverer.CurrentSize())
	require.Equal(t, uint32(estimateMaxPayloadSize(mtu)), tc.conn.maxPayloadSizeEstimate.Load())
}

// The first ACK after the revalidation might only acknowledge packets that don't prove the
// previous path MTU, e.g. a packet smaller than the MTU, but the next one can.
func TestMTUBlackholeRevalidationUndoneByLaterAck(t *testing.T) {
	tc, now := newBlackholeAckTestConn(t)
	mtu := tc.conn.mtuDiscoverer.CurrentSize()
	tc.conn.registerPackedShortHeaderPacket(shortHeaderPacket{
		PacketNumber: 13,
		Frames:       []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		Length:       mtu - 10,
	}, protocol.ECNNon, now)
	triggerBlackholeRevalidation(t, tc, now)

	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 13, Largest: 13}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(80*time.Millisecond)))
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), tc.conn.mtuDiscoverer.CurrentSize())
	ack = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 10, Largest: 13}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(90*time.Millisecond)))
	require.Equal(t, mtu, tc.conn.mtuDiscoverer.CurrentSize())
}

// In a real blackhole, only packets sent at the base size after the revalidation are acknowledged.
func TestMTUBlackholeRevalidationKeptWithoutAckOfLargePacket(t *testing.T) {
	tc, now := newBlackholeAckTestConn(t)
	triggerBlackholeRevalidation(t, tc, now)

	tc.conn.registerPackedShortHeaderPacket(shortHeaderPacket{
		PacketNumber: 20,
		Frames:       []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		Length:       protocol.MinInitialPacketSize,
	}, protocol.ECNNon, now.Add(70*time.Millisecond))
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 20, Largest: 20}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(80*time.Millisecond)))
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), tc.conn.mtuDiscoverer.CurrentSize())
	// once packets sent after the revalidation were acknowledged, late ACKs don't undo it
	ack = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 20, Largest: 20}, {Smallest: 10, Largest: 12}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(90*time.Millisecond)))
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), tc.conn.mtuDiscoverer.CurrentSize())
}

// An application request to revalidate the path MTU is never undone.
func TestMTUBlackholeRevalidationRequestedByApplicationNotUndone(t *testing.T) {
	tc, now := newBlackholeAckTestConn(t)
	tc.conn.RevalidatePathMTU()
	triggerBlackholeRevalidation(t, tc, now)

	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 10, Largest: 12}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(80*time.Millisecond)))
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), tc.conn.mtuDiscoverer.CurrentSize())
}

// An MTU probe in flight at the revalidation is acknowledged afterwards. The reset MTU
// discoverer ignores its ACK, but it shows that the path delivers packets larger than the
// previous path MTU: the revalidation is undone and the probed size applies.
func TestMTUBlackholeRevalidationUndoneByAckOfProbe(t *testing.T) {
	tc, now := newBlackholeAckTestConn(t)
	ping, size := tc.conn.mtuDiscoverer.GetPing(now)
	tc.conn.registerPackedShortHeaderPacket(shortHeaderPacket{
		PacketNumber:         13,
		Frames:               []ackhandler.Frame{ping},
		Length:               size,
		IsPathMTUProbePacket: true,
	}, protocol.ECNNon, now)
	triggerBlackholeRevalidation(t, tc, now)

	ping.Handler.OnAcked(ping.Frame) // what the sent packet handler does when the probe is acknowledged
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 13, Largest: 13}}}
	require.NoError(t, tc.conn.handleAckFrame(ack, protocol.Encryption1RTT, now.Add(80*time.Millisecond)))
	require.Equal(t, size, tc.conn.mtuDiscoverer.CurrentSize())
	require.Equal(t, uint32(estimateMaxPayloadSize(size)), tc.conn.maxPayloadSizeEstimate.Load())
	require.True(t, tc.conn.mtuDiscoverer.ShouldSendProbe(now.Add(time.Hour)))
}
