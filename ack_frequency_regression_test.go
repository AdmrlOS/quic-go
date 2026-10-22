package quic

import (
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/qerr"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"testing"
	"time"
)

func TestAckFrequencyPositiveDurationOverflow(t *testing.T) {
	for _, value := range []uint64{1<<61 + 1000, 1<<60 + 2000, quicvarint.Max} {
		t.Run(string(rune(value%100)), func(t *testing.T) {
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

var _ = time.Millisecond
