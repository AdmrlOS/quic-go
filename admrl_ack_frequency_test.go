package quic

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestHandleAckFrequencyFrames(t *testing.T) {
	newConn := func(t *testing.T) *Conn {
		return newServerTestConnection(t, gomock.NewController(t), &Config{EnableAckFrequency: true}, false).conn.Conn
	}
	connID := protocol.ConnectionID{}
	now := monotime.Now()

	t.Run("valid", func(t *testing.T) {
		conn := newConn(t)
		_, err := conn.handleFrame(&wire.AckFrequencyFrame{SequenceNumber: 0, AckElicitingThreshold: 9, RequestMaxAckDelay: 20 * time.Millisecond, ReorderingThreshold: 3}, protocol.Encryption1RTT, connID, now)
		require.NoError(t, err)
		_, err = conn.handleFrame(&wire.ImmediateAckFrame{}, protocol.Encryption1RTT, connID, now)
		require.NoError(t, err)
	})

	for name, f := range map[string]wire.Frame{
		"max ack delay below min_ack_delay": &wire.AckFrequencyFrame{SequenceNumber: 0, RequestMaxAckDelay: 10 * time.Microsecond},
		"max ack delay of 2^14 ms":          &wire.AckFrequencyFrame{SequenceNumber: 0, RequestMaxAckDelay: 16384 * time.Millisecond},
	} {
		t.Run("invalid: "+name, func(t *testing.T) {
			_, err := newConn(t).handleFrame(f, protocol.Encryption1RTT, connID, now)
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
		})
	}

	// the frames must not be sent in 0-RTT packets
	for name, f := range map[string]wire.Frame{
		"ACK_FREQUENCY": &wire.AckFrequencyFrame{RequestMaxAckDelay: 10 * time.Millisecond},
		"IMMEDIATE_ACK": &wire.ImmediateAckFrame{},
	} {
		t.Run("0-RTT "+name, func(t *testing.T) {
			_, err := newConn(t).handleFrame(f, protocol.Encryption0RTT, connID, now)
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
		})
	}
}

func TestAckFrequencyNegotiation(t *testing.T) {
	minAckDelay := time.Millisecond
	for name, tc := range map[string]struct {
		enabled, confirmed bool
		peer               *time.Duration
		expected           bool
	}{
		"both enabled":                  {true, true, &minAckDelay, true},
		"peer didn't advertise support": {true, true, nil, false},
		"locally disabled":              {false, true, &minAckDelay, false},
		"handshake not confirmed":       {true, false, &minAckDelay, false},
	} {
		t.Run(name, func(t *testing.T) {
			conn := newServerTestConnection(t, gomock.NewController(t), &Config{EnableAckFrequency: tc.enabled}, false).conn.Conn
			conn.handshakeConfirmed = tc.confirmed
			conn.peerParams = &wire.TransportParameters{MinAckDelay: tc.peer}
			require.Equal(t, tc.expected, conn.ackFrequencyNegotiated())
			conn.queueImmediateAckForProbe()
			// IMMEDIATE_ACK is only queued if negotiated
			require.Equal(t, tc.expected, conn.framer.HasData())
		})
	}
}

func TestDefaultAckFrequencyPolicy(t *testing.T) {
	const mtu = 1200
	base := AckFrequencyState{
		SmoothedRTT:       200 * time.Millisecond,
		MaxDatagramSize:   mtu,
		PeerMinAckDelay:   time.Millisecond,
		CongestionWindow:  400 * mtu,
		PacketsSentPerRTT: 400,
	}
	with := func(f func(*AckFrequencyState)) AckFrequencyState { s := base; f(&s); return s }

	// 400 packets in flight: every 100th would be possible, but the policy is bounded to 16.
	// RTT/4 = 50 ms is bounded to 25 ms.
	require.Equal(t, AckFrequencyRequest{AckElicitingThreshold: 15, MaxAckDelay: 25 * time.Millisecond, ReorderingThreshold: 3}, DefaultAckFrequencyPolicy(base))

	// a quarter of the window: 40 packets / 4 = 10 per ACK
	r := DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.CongestionWindow = 40 * mtu; s.PacketsSentPerRTT = 40 }))
	require.Equal(t, uint64(9), r.AckElicitingThreshold)

	// an eighth of the window in slow start, RTT/8 delay
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) {
		s.CongestionWindow = 80 * mtu
		s.PacketsSentPerRTT = 80
		s.InSlowStart = true
	}))
	require.Equal(t, AckFrequencyRequest{AckElicitingThreshold: 9, MaxAckDelay: 25 * time.Millisecond, ReorderingThreshold: 3}, r)
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.InSlowStart = true; s.SmoothedRTT = 80 * time.Millisecond }))
	require.Equal(t, 10*time.Millisecond, r.MaxAckDelay)

	// at least every 2nd packet, once something was requested
	cur := AckFrequencyRequest{AckElicitingThreshold: 15, MaxAckDelay: 25 * time.Millisecond, ReorderingThreshold: 3}
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.CongestionWindow = 4 * mtu; s.Current = cur }))
	require.Equal(t, uint64(1), r.AckElicitingThreshold)

	// loss recovery: back to the RFC 9000 cadence
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.InRecovery = true; s.Current = cur }))
	require.Equal(t, uint64(1), r.AckElicitingThreshold)

	// don't decimate what the endpoint barely sends: nothing is requested
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.PacketsSentPerRTT = 5 }))
	require.Zero(t, r)

	// the delay is never below the peer's min_ack_delay
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) {
		s.SmoothedRTT = 400 * time.Microsecond
		s.PeerMinAckDelay = 5 * time.Millisecond
	}))
	require.Equal(t, 5*time.Millisecond, r.MaxAckDelay)

	// no RTT estimate yet
	require.Zero(t, DefaultAckFrequencyPolicy(AckFrequencyState{MaxDatagramSize: mtu, CongestionWindow: 100 * mtu}))

	// hysteresis: small changes don't produce a new request
	cur = DefaultAckFrequencyPolicy(base)
	r = DefaultAckFrequencyPolicy(with(func(s *AckFrequencyState) { s.CongestionWindow = 200 * mtu; s.PacketsSentPerRTT = 200; s.Current = cur }))
	require.Equal(t, cur, r)
}
