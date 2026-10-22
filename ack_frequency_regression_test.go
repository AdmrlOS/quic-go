package quic

import (
	"fmt"
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/qerr"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestAckFrequencyPositiveDurationOverflow(t *testing.T) {
	for _, value := range []uint64{1<<61 + 1000, 1<<60 + 2000, quicvarint.Max} {
		t.Run(fmt.Sprint(value), func(t *testing.T) {
			b := quicvarint.Append(nil, 0)
			b = quicvarint.Append(b, 100)
			b = quicvarint.Append(b, value)
			b = quicvarint.Append(b, 3)
			p := wire.NewFrameParser(false, false, true)
			f, _, err := p.ParseLessCommonFrame(wire.FrameTypeAckFrequency, b, protocol.Version1)
			require.NoError(t, err)
			c := newServerTestConnection(t, gomock.NewController(t), &Config{EnableAckFrequency: true}, false).conn
			_, err = c.handleFrame(f, protocol.Encryption1RTT, protocol.ConnectionID{}, monotime.Now())
			var te *qerr.TransportError
			require.ErrorAs(t, err, &te)
			require.Equal(t, qerr.ProtocolViolation, te.ErrorCode)
		})
	}
}

func TestAckFrequencyPositiveMinDelayOverflow(t *testing.T) {
	for _, value := range []uint64{1<<61 + 1000, 1<<60 + 2000, quicvarint.Max} {
		b := quicvarint.Append(nil, 0xff04de1b)
		v := quicvarint.Append(nil, value)
		b = quicvarint.Append(b, uint64(len(v)))
		b = append(b, v...)
		b = append(b, 0x0f, 0)
		var p wire.TransportParameters
		err := p.Unmarshal(b, protocol.PerspectiveClient)
		var te *qerr.TransportError
		require.ErrorAs(t, err, &te)
		require.Equal(t, qerr.TransportParameterError, te.ErrorCode)
	}
}

func TestAckFrequencyObsoleteInvalidIgnored(t *testing.T) {
	c := newServerTestConnection(t, gomock.NewController(t), &Config{EnableAckFrequency: true}, false).conn
	require.NoError(t, c.handleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 10, RequestMaxAckDelay: time.Millisecond}, protocol.Encryption1RTT))
	for _, seq := range []uint64{9, 10} {
		require.NoError(t, c.handleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: seq}, protocol.Encryption1RTT))
	}
	require.Error(t, c.handleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 11}, protocol.Encryption1RTT))
	require.NoError(t, c.handleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 11, RequestMaxAckDelay: time.Millisecond}, protocol.Encryption1RTT))
}

func TestAckFrequencyPolicyBounds(t *testing.T) {
	c := newServerTestConnection(t, gomock.NewController(t), &Config{EnableAckFrequency: true}, false).conn
	c.sendAckFrequency(AckFrequencyRequest{AckElicitingThreshold: 1 << 62, ReorderingThreshold: ^uint64(0), MaxAckDelay: time.Millisecond}, monotime.Now())
	require.LessOrEqual(t, c.ackFrequency.last.AckElicitingThreshold, uint64(quicvarint.Max))
	require.Equal(t, uint64(1<<30), c.ackFrequency.last.ReorderingThreshold)
	f := wire.AckFrequencyFrame{AckElicitingThreshold: c.ackFrequency.last.AckElicitingThreshold, RequestMaxAckDelay: time.Millisecond}
	require.NotPanics(t, func() { f.Length(protocol.Version1) })
	c.ackFrequency.nextSeq = quicvarint.Max + 1
	before := c.ackFrequency.last
	c.sendAckFrequency(AckFrequencyRequest{MaxAckDelay: 2 * time.Millisecond}, monotime.Now())
	require.Equal(t, before, c.ackFrequency.last)
}
