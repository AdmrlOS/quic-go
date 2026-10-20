package quic

import (
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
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

func newBlackholeTestConn() *Conn {
	c := &Conn{rttStats: &utils.RTTStats{}, handshakeConfirmed: true}
	c.rttStats.UpdateRTT(20*time.Millisecond, 0)
	c.mtuDiscoverer = newMTUDiscoverer(c.rttStats, 1400, 1452, nil)
	c.noteSentPacketSizeForMTU(1400, false)
	return c
}

// A stalled run loop fires consecutive timeouts back to back. They carry no
// information about the path, because the probes sent after the first one
// never had a chance to be acknowledged.
func TestMTUBlackholeIgnoresBackToBackTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	if c.noteLossDetectionTimeoutForMTU(now) {
		t.Fatal("revalidated after first timeout")
	}
	if c.noteLossDetectionTimeoutForMTU(now.Add(4 * time.Millisecond)) {
		t.Fatal("revalidated on a timeout earlier than one RTT after the previous one")
	}
}

func TestMTUBlackholeDetectsSpacedTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	if c.noteLossDetectionTimeoutForMTU(now) {
		t.Fatal("revalidated after first timeout")
	}
	if !c.noteLossDetectionTimeoutForMTU(now.Add(60 * time.Millisecond)) {
		t.Fatal("did not revalidate after two timeouts separated by more than an RTT")
	}
}

func TestMTUBlackholeAckResetsTimeouts(t *testing.T) {
	c := newBlackholeTestConn()
	now := monotime.Now()
	c.noteLossDetectionTimeoutForMTU(now)
	c.mtuBlackholeTimeouts, c.mtuBlackholeLastTimeout = 0, 0 // what an ACK of a 1-RTT packet does
	if c.noteLossDetectionTimeoutForMTU(now.Add(60 * time.Millisecond)) {
		t.Fatal("revalidated although an ACK intervened")
	}
}

// Timeouts caused by an outstanding small packet (for example a tail PING) say
// nothing about the path MTU, even if they repeat.
func TestMTUBlackholeIgnoresTimeoutsWithoutLargeUnackedPackets(t *testing.T) {
	c := newBlackholeTestConn()
	c.mtuLargePacketSinceAck = false
	c.noteSentPacketSizeForMTU(33, false)
	c.noteSentPacketSizeForMTU(1450, true) // MTU probes are expected to be lost
	now := monotime.Now()
	for i := range 5 {
		if c.noteLossDetectionTimeoutForMTU(now.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("revalidated on timeout %d without a large unacknowledged packet", i+1)
		}
	}
}
