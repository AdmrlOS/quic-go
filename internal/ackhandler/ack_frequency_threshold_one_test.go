package ackhandler

import (
	"fmt"
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestAckFrequencyNegotiatedPruningFloor(t *testing.T) {
	for _, negotiateBeforePruning := range []bool{false, true} {
		h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
		now := monotime.Now()
		if negotiateBeforePruning {
			h.SetAckFrequency(0, 100, 25*time.Millisecond, 1)
		}
		for pn := protocol.PacketNumber(0); pn <= 128; pn += 2 {
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, now, true))
		}
		if !negotiateBeforePruning {
			require.False(t, h.IsPotentiallyDuplicate(0))
			h.SetAckFrequency(0, 100, 25*time.Millisecond, 1)
		}
		require.True(t, h.IsPotentiallyDuplicate(0))
		require.Equal(t, protocol.PacketNumber(2), h.packetHistory.deletedBelow)
		require.NotNil(t, h.GetAckFrame(now, false))
		require.NoError(t, h.ReceivedPacket(129, protocol.ECNNon, now, true))
		require.Nil(t, h.GetAckFrame(now, true), "evicted gaps were already reported")
	}
}

func TestAckFrequencyThresholdOneLeadingGap(t *testing.T) {
	for _, floor := range []protocol.PacketNumber{0, 1, 10} {
		t.Run(fmt.Sprint(floor), func(t *testing.T) {
			h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
			now := monotime.Now()
			h.IgnoreBelow(floor)
			require.True(t, h.SetAckFrequency(0, 100, 25*time.Millisecond, 1))
			require.NoError(t, h.ReceivedPacket(floor+1, protocol.ECNNon, now, true))
			require.NotNil(t, h.GetAckFrame(now, true), "leading gap must queue an immediate ACK")
		})
	}
	t.Run("ignored prefix is not missing", func(t *testing.T) {
		h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
		now := monotime.Now()
		h.IgnoreBelow(10)
		h.SetAckFrequency(0, 100, 25*time.Millisecond, 1)
		require.NoError(t, h.ReceivedPacket(10, protocol.ECNNon, now, true))
		require.Nil(t, h.GetAckFrame(now, true))
	})
}

func TestAckFrequencyThresholdOneNonElicitingLargest(t *testing.T) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	now := monotime.Now()
	h.SetAckFrequency(0, 100, 25*time.Millisecond, 1)
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, now, true))
	require.NotNil(t, h.GetAckFrame(now, false))
	require.NoError(t, h.ReceivedPacket(100, protocol.ECNNon, now, false))
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, now, true))
	require.Nil(t, h.GetAckFrame(now, true), "non-eliciting PN100 must not expose a gap below Largest Unacked1")
}
