package ackhandler

import (
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

// The race correctness counterpart of the OS-loopback performance comparison:
// a scripted lossless link exposes every ACK decision, independent of batching.
func TestAckFrequencyScriptedLinkAckRatio(t *testing.T) {
	count := func(enabled bool) int {
		h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
		if enabled {
			h.SetAckFrequency(0, 7, 25*time.Millisecond, 1)
		}
		now := monotime.Now()
		acks := 0
		for pn := protocol.PacketNumber(0); pn < 800; pn++ {
			now = now.Add(time.Microsecond)
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, now, true))
			if ack := h.GetAckFrame(now, true); ack != nil {
				require.Equal(t, pn, ack.LargestAcked())
				acks++
			}
		}
		require.Zero(t, h.GetAlarmTimeout())
		return acks
	}
	baseline, enabled := count(false), count(true)
	require.Equal(t, 400, baseline)
	require.Equal(t, 100, enabled)
	require.Equal(t, baseline, enabled*4)
}
