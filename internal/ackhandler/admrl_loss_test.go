package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

type lossOnlyController struct {
	congestion.SendAlgorithmWithDebugInfos
	losses int
}

func (c *lossOnlyController) OnCongestionEvent(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount) {
	c.losses++
}

func TestAdmrlLossStatsIndependentOfController(t *testing.T) {
	stats := &utils.ConnectionStats{}
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), stats, false, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	controller := &lossOnlyController{SendAlgorithmWithDebugInfos: h.congestion}
	h.congestion = controller
	var packets packetTracker
	now := monotime.Now()
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	h.appDataPackets.largestAcked = pn + 5
	h.detectLostPackets(now.Add(time.Second), protocol.Encryption1RTT)
	require.Equal(t, 1, controller.losses)
	require.Equal(t, uint64(1), stats.PacketsLost.Load())
	require.Equal(t, uint64(1200), stats.BytesLost.Load())
	h.detectLostPackets(now.Add(2*time.Second), protocol.Encryption1RTT)
	require.Equal(t, uint64(1), stats.PacketsLost.Load())
}
