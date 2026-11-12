package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestAckFrequencyNonElicitingLargest(t *testing.T) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	now := monotime.Now()
	h.SetAckFrequency(0, 100, 25*time.Millisecond, 3)
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, now, true))
	require.NoError(t, h.ReceivedPacket(100, protocol.ECNNon, now, false))
	require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, now, true))
	require.False(t, h.ackQueued)
}

func TestAckFrequencyLeadingMissing(t *testing.T) {
	for _, floor := range []protocol.PacketNumber{0, 3} {
		h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
		now := monotime.Now()
		h.IgnoreBelow(floor)
		h.SetAckFrequency(0, 100, 25*time.Millisecond, 3)
		for _, pn := range []protocol.PacketNumber{3, 4, 5} {
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, now, true))
		}
		require.Equal(t, floor == 0, h.ackQueued)
	}
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	_, ok := h.smallestUnreportedMissing()
	require.False(t, ok)
}

func TestAckFrequencyAlarmIncreaseThenDecrease(t *testing.T) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	now := monotime.Now()
	h.SetAckFrequency(0, 100, 25*time.Millisecond, 0)
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, now, true))
	h.SetAckFrequency(1, 100, 50*time.Millisecond, 0)
	h.SetAckFrequency(2, 100, 10*time.Millisecond, 0)
	require.Equal(t, now.Add(10*time.Millisecond), h.GetAlarmTimeout())
}

func TestAckFrequencyPendingAlarmUpdate(t *testing.T) {
	for _, delay := range []time.Duration{time.Millisecond, 50 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
			now := monotime.Now()
			h.SetAckFrequency(0, 100, 25*time.Millisecond, 0)
			require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, now, true))
			h.SetAckFrequency(1, 100, delay, 0)
			require.Equal(t, now.Add(min(delay, 25*time.Millisecond)), h.GetAlarmTimeout())
			require.NotNil(t, h.GetAckFrame(now.Add(min(delay, 25*time.Millisecond)), true))
		})
	}
}
