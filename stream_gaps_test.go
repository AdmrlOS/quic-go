package quic

import (
	"testing"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestConfiguredStreamGapLimit(t *testing.T) {
	for _, limit := range []int{0, 3000} {
		c := newServerTestConnection(t, gomock.NewController(t), &Config{MaxStreamGaps: limit, InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 16 << 20}, false).conn
		c.peerParams = &wire.TransportParameters{}
		s := newReceiveStream(0, c, c.newFlowController(0))
		for i := 1; i <= 1500; i++ {
			err := s.handleStreamFrame(&wire.StreamFrame{Offset: protocol.ByteCount(i * 2400), Data: make([]byte, 1200)}, monotime.Now())
			if limit == 0 && i == 1000 {
				require.ErrorContains(t, err, "too many gaps")
				break
			}
			require.NoError(t, err)
		}
	}
}

func TestStreamGapConfigBound(t *testing.T) {
	c := &Config{MaxStreamGaps: 1 << 30}
	require.NoError(t, validateConfig(c))
	require.Equal(t, 16384, c.MaxStreamGaps)
	require.Equal(t, 16384, populateConfig(c).MaxStreamGaps)
}
