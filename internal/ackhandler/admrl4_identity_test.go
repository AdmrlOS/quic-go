package ackhandler

import (
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

// Compare admission, duplicate classification, ACK ranges, ECN and alarms to
// the frozen admrl.4 implementation, including replay of pruned packet numbers.
func TestDisabledAckFrequencyMatchesAdmrl4(t *testing.T) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	base := newBaselineAppDataReceivedPacketTracker(utils.DefaultLogger)
	now := monotime.Now()
	sequence := make([]protocol.PacketNumber, 0, 80)
	for pn := protocol.PacketNumber(0); pn <= 128; pn += 2 {
		sequence = append(sequence, pn)
	}
	sequence = append(sequence, 0, 0, 1, 128, 130, 129, 200, 131, 201)
	for i, pn := range sequence {
		now = now.Add(time.Millisecond)
		duplicate := base.IsPotentiallyDuplicate(pn)
		require.Equal(t, duplicate, h.IsPotentiallyDuplicate(pn), "step %d PN%d", i, pn)
		if !duplicate {
			ecn := protocol.ECT0
			if i%7 == 0 {
				ecn = protocol.ECNCE
			}
			eliciting := i%5 != 0 || pn == 0
			require.NoError(t, base.ReceivedPacket(pn, ecn, now, eliciting))
			require.NoError(t, h.ReceivedPacket(pn, ecn, now, eliciting))
		}
		require.Equal(t, base.GetAlarmTimeout(), h.GetAlarmTimeout(), "step %d", i)
		// Flush after the pruning boundary so replay cannot hide behind pending ACKs.
		onlyQueued := i != 64
		require.Equal(t, base.GetAckFrame(now, onlyQueued), h.GetAckFrame(now, onlyQueued), "step %d", i)
	}
	for _, pn := range []protocol.PacketNumber{0, 1, 2, 128, 129, 300} {
		require.Equal(t, base.IsPotentiallyDuplicate(pn), h.IsPotentiallyDuplicate(pn))
	}
}

func TestDisabledHandshakeHistoryMatchesAdmrl4(t *testing.T) {
	h := newReceivedPacketTracker()
	base := newBaselineReceivedPacketTracker()
	for pn := protocol.PacketNumber(0); pn <= 128; pn += 2 {
		require.NoError(t, base.ReceivedPacket(pn, protocol.ECNNon, true))
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, true))
	}
	require.Equal(t, base.GetAckFrame(), h.GetAckFrame())
	require.Equal(t, base.IsPotentiallyDuplicate(0), h.IsPotentiallyDuplicate(0))
	require.NoError(t, base.ReceivedPacket(0, protocol.ECNNon, true))
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, true))
	require.Equal(t, base.GetAckFrame(), h.GetAckFrame())
}
