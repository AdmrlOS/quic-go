package ackhandler

import (
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/congestion"
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

type retireController struct {
	losses  int
	retired []int64
}

func (c *retireController) OnPacketSent(time.Time, int64, int64, int64, bool) {}
func (c *retireController) CanSend(int64) bool                                { return true }
func (c *retireController) MaybeExitSlowStart()                               {}
func (c *retireController) OnPacketAcked(int64, int64, int64, time.Time)      {}
func (c *retireController) OnCongestionEvent(int64, int64, int64)             { c.losses++ }
func (c *retireController) OnSpuriousLoss(int64)                              {}
func (c *retireController) OnRetransmissionTimeout(bool)                      {}
func (c *retireController) SetMaxDatagramSize(int64)                          {}
func (c *retireController) InSlowStart() bool                                 { return false }
func (c *retireController) InRecovery() bool                                  { return false }
func (c *retireController) GetCongestionWindow() int64                        { return 38400 }
func (c *retireController) PacingRate() uint64                                { return 100000 }
func (c *retireController) OnAppLimited(int64)                                {}
func (c *retireController) OnPacketRetired(pn int64)                          { c.retired = append(c.retired, pn) }

// Dropping a space's keys releases outstanding sends to the controller as
// retired: neither delivery nor congestion loss.
func TestNeutralRetirementOnKeyDrop(t *testing.T) {
	rtt := utils.NewRTTStats()
	h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, false, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	rc := &retireController{}
	h.congestion = congestion.NewExternal(func(congestion.RTTStats, int64) congestion.Controller { return rc }, rtt, 1200)

	var packets packetTracker
	now := monotime.Now()
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceInitial)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false, false)
	require.Empty(t, rc.retired)

	h.DropPackets(protocol.EncryptionInitial, now)
	require.Equal(t, []int64{int64(pn)}, rc.retired)
	require.Zero(t, rc.losses, "retirement must not be reported as congestion loss")
}
