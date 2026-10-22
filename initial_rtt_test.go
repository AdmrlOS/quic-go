package quic

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestConfiguredInitialRTT(t *testing.T) {
	c := newClientTestConnection(t, gomock.NewController(t), &Config{InitialRTT: 230 * time.Millisecond}, false).conn
	require.Equal(t, 230*time.Millisecond, c.rttStats.SmoothedRTT())
	require.Equal(t, 460*time.Millisecond, c.rttStats.PTO(false))
	require.False(t, c.rttStats.HasMeasurement())
	c.rttStats.UpdateRTT(40*time.Millisecond, 0)
	require.Equal(t, 40*time.Millisecond, c.rttStats.SmoothedRTT())
}

func TestInitialRTTConfigBounds(t *testing.T) {
	for _, d := range []time.Duration{-1, time.Nanosecond, 3 * time.Second} {
		require.Error(t, validateConfig(&Config{InitialRTT: d}))
	}
	for _, d := range []time.Duration{0, time.Millisecond, 2 * time.Second} {
		c := &Config{InitialRTT: d}
		require.NoError(t, validateConfig(c))
		require.Equal(t, d, populateConfig(c).InitialRTT)
	}
}
