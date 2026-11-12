package congestion

import (
	"testing"

	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

type retiringController struct {
	testController
	retired []int64
}

func (c *retiringController) OnPacketRetired(pn int64) { c.retired = append(c.retired, pn) }

func TestPacketRetirementHandlerFor(t *testing.T) {
	rtt := &utils.RTTStats{}

	plain := NewExternal(func(RTTStats, int64) Controller { return &testController{} }, rtt, 1200)
	require.Nil(t, PacketRetirementHandlerFor(plain), "controllers that do not implement the hook get none")

	rc := &retiringController{}
	ext := NewExternal(func(RTTStats, int64) Controller { return rc }, rtt, 1200)
	h := PacketRetirementHandlerFor(ext)
	require.NotNil(t, h)
	h.OnPacketRetired(7)
	require.Equal(t, []int64{7}, rc.retired)

	require.Nil(t, PacketRetirementHandlerFor(NewCubicSender(DefaultClock{}, rtt, &utils.ConnectionStats{}, 1200, true, nil)), "built-in algorithms never expose the hook")
}
