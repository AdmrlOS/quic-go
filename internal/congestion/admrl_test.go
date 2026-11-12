package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestAdmrlControllerPacing(t *testing.T) {
	rtt := &utils.RTTStats{}
	called := false
	factory := func(r RTTStats, mtu int64) Controller {
		require.Same(t, rtt, r)
		require.Equal(t, int64(1200), mtu)
		called = true
		return nil
	}
	require.Nil(t, NewExternal(factory, rtt, 1200))
	require.True(t, called)
	c := NewExternal(func(RTTStats, int64) Controller { return &testController{} }, rtt, 1200)
	now := monotime.Now()
	for i := range 20 {
		c.OnPacketSent(now, 0, protocol.PacketNumber(i), 1200, true)
	}
	require.False(t, c.HasPacingBudget(now))
	require.True(t, c.TimeUntilSend(0).After(now))
}

type testController struct{}

func (*testController) OnPacketSent(_ time.Time, _, _, _ int64, _ bool) {}
func (*testController) CanSend(int64) bool                              { return true }
func (*testController) MaybeExitSlowStart()                             {}
func (*testController) OnPacketAcked(_, _, _ int64, _ time.Time)        {}
func (*testController) OnCongestionEvent(_, _, _ int64)                 {}
func (*testController) OnSpuriousLoss(int64)                            {}
func (*testController) OnRetransmissionTimeout(bool)                    {}
func (*testController) SetMaxDatagramSize(int64)                        {}
func (*testController) InSlowStart() bool                               { return false }
func (*testController) InRecovery() bool                                { return false }
func (*testController) GetCongestionWindow() int64                      { return 38400 }
func (*testController) PacingRate() uint64                              { return 100000 }
func (*testController) OnAppLimited(int64)                              {}
