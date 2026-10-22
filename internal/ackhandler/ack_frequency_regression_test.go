package ackhandler

import (
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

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
