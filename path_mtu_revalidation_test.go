package quic

import (
	"testing"

	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
)

func TestRevalidatePathMTURequest(t *testing.T) {
	c := &Conn{sendingScheduled: make(chan struct{}, 1), rttStats: &utils.RTTStats{}, config: &Config{}}
	c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1400, 1452, nil)
	c.RevalidatePathMTU()
	select {
	case <-c.sendingScheduled:
	default:
		t.Fatal("request did not wake connection")
	}
	c.applyPathMTURevalidation()
	if got := c.mtuDiscoverer.CurrentSize(); got != protocol.MinInitialPacketSize {
		t.Fatalf("MTU=%d", got)
	}
	if c.pathMTURevalidation.Load() {
		t.Fatal("request not consumed")
	}
}
