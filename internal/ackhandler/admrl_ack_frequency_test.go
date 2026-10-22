package ackhandler

import (
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/AdmrlOS/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// receive feeds ack-eliciting packets into the tracker and reports whether an ACK is queued after each.
func queuedAfter(t *testing.T, tr *appDataReceivedPacketTracker, now monotime.Time, ecn protocol.ECN, pns ...protocol.PacketNumber) []bool {
	t.Helper()
	var res []bool
	for _, pn := range pns {
		require.NoError(t, tr.ReceivedPacket(pn, ecn, now, true))
		res = append(res, tr.ackQueued)
	}
	return res
}

func TestAckFrequencyThresholdDelaysAcks(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 3, 20*time.Millisecond, 1)) // ack after more than 3 packets
	now := monotime.Now()
	// 4th ack-eliciting packet triggers the ACK
	require.Equal(t, []bool{false, false, false, true}, queuedAfter(t, tr, now, protocol.ECNNon, 0, 1, 2, 3))
	require.NotNil(t, tr.GetAckFrame(now, true))
	// and the counter restarts
	require.Equal(t, []bool{false, false, false, true}, queuedAfter(t, tr, now, protocol.ECNNon, 4, 5, 6, 7))
}

func TestAckFrequencyThresholdZeroAcksEveryPacket(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 0, 20*time.Millisecond, 1))
	require.Equal(t, []bool{true}, queuedAfter(t, tr, monotime.Now(), protocol.ECNNon, 0))
}

func TestAckFrequencyMaxAckDelayAlarmFromFirstPacket(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 10, 20*time.Millisecond, 1))
	start := monotime.Now()
	for i := range 5 {
		// packets trickle in every 10 ms: the alarm must stay anchored at the first unacked packet
		require.NoError(t, tr.ReceivedPacket(protocol.PacketNumber(i), protocol.ECNNon, start.Add(time.Duration(i)*10*time.Millisecond), true))
	}
	require.Equal(t, start.Add(20*time.Millisecond), tr.GetAlarmTimeout())
	require.False(t, tr.ackQueued)
	require.Nil(t, tr.GetAckFrame(start.Add(19*time.Millisecond), true))
	require.NotNil(t, tr.GetAckFrame(start.Add(20*time.Millisecond), true))
	require.True(t, tr.GetAlarmTimeout().IsZero())
}

func TestAckFrequencyDefaultAlarmUnchanged(t *testing.T) {
	// without ACK_FREQUENCY the (upstream) behavior of re-arming the alarm for every packet is kept
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	start := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(0, protocol.ECNNon, start, true))
	require.Equal(t, start.Add(MaxAckDelay), tr.GetAlarmTimeout())
}

func TestAckFrequencyIgnoresObsoleteFrames(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(5, 3, 20*time.Millisecond, 1))
	require.False(t, tr.SetAckFrequency(5, 9, 20*time.Millisecond, 1)) // duplicate
	require.False(t, tr.SetAckFrequency(4, 9, 20*time.Millisecond, 1)) // reordered
	require.Equal(t, uint64(3), tr.ackElicitingThreshold)
	require.True(t, tr.SetAckFrequency(6, 9, 20*time.Millisecond, 1))
	require.Equal(t, uint64(9), tr.ackElicitingThreshold)
}

func TestAckFrequencyImmediateAck(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 10, 20*time.Millisecond, 1))
	now := monotime.Now()
	require.Equal(t, []bool{false}, queuedAfter(t, tr, now, protocol.ECNNon, 0))
	// IMMEDIATE_ACK handled before the packet is registered (frames are processed first)
	tr.RequestImmediateAck()
	require.Equal(t, []bool{true}, queuedAfter(t, tr, now, protocol.ECNNon, 1))
	require.NotNil(t, tr.GetAckFrame(now, true))
	// the request is consumed by the ACK
	require.Equal(t, []bool{false}, queuedAfter(t, tr, now, protocol.ECNNon, 2))
}

func TestAckFrequencyImmediateAckNoPending(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	tr.RequestImmediateAck()
	require.False(t, tr.ackQueued) // nothing to acknowledge
	require.Nil(t, tr.GetAckFrame(monotime.Now(), true))
}

func TestAckFrequencyECNTransitionOnly(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 10, 20*time.Millisecond, 1))
	now := monotime.Now()
	require.Equal(t, []bool{false}, queuedAfter(t, tr, now, protocol.ECT0, 0))
	// first CE after non-CE: immediate
	require.Equal(t, []bool{true}, queuedAfter(t, tr, now, protocol.ECNCE, 1))
	require.NotNil(t, tr.GetAckFrame(now, true))
	// consecutive CE marks do not each trigger an ACK
	require.Equal(t, []bool{false, false}, queuedAfter(t, tr, now, protocol.ECNCE, 2, 3))
	// CE -> non-CE -> CE is a new transition
	require.Equal(t, []bool{false, true}, func() []bool {
		a := queuedAfter(t, tr, now, protocol.ECT0, 4)
		b := queuedAfter(t, tr, now, protocol.ECNCE, 5)
		return append(a, b...)
	}())
}

func TestAckFrequencyECNThresholdOneKeepsEveryCE(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 1, 20*time.Millisecond, 1))
	now := monotime.Now()
	require.Equal(t, []bool{true}, queuedAfter(t, tr, now, protocol.ECNCE, 0))
	require.NotNil(t, tr.GetAckFrame(now, true))
	require.Equal(t, []bool{true}, queuedAfter(t, tr, now, protocol.ECNCE, 1))
}

// Examples from draft-ietf-quic-ack-frequency-11, section 6.2.1, with acks only due to reordering.
func TestAckFrequencyReorderingThreshold3(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 1000, time.Second, 3))
	now := monotime.Now()
	for _, tc := range []struct {
		pn  protocol.PacketNumber
		ack bool
	}{{0, false}, {1, false}, {3, false}, {4, false}, {5, true}, {8, false}, {9, true}, {10, true}} {
		require.Equal(t, []bool{tc.ack}, queuedAfter(t, tr, now, protocol.ECNNon, tc.pn), "pn %d", tc.pn)
		if tc.ack {
			require.NotNil(t, tr.GetAckFrame(now, true))
		}
	}
}

func TestAckFrequencyReorderingThreshold5(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 1000, time.Second, 5))
	now := monotime.Now()
	for _, tc := range []struct {
		pn  protocol.PacketNumber
		ack bool
	}{{0, false}, {1, false}, {3, false}, {5, false}, {6, false}, {7, true}, {8, false}, {9, true}} {
		require.Equal(t, []bool{tc.ack}, queuedAfter(t, tr, now, protocol.ECNNon, tc.pn), "pn %d", tc.pn)
		if tc.ack {
			require.NotNil(t, tr.GetAckFrame(now, true))
		}
	}
}

func TestAckFrequencyReorderingThresholdZeroIgnoresGaps(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 1000, time.Second, 0))
	now := monotime.Now()
	require.Equal(t, []bool{false, false, false, false}, queuedAfter(t, tr, now, protocol.ECNNon, 0, 1, 5, 9))
}

func TestAckFrequencyReorderedPacketBelowLargestAckedIsAckedImmediately(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.True(t, tr.SetAckFrequency(1, 1000, time.Second, 0))
	now := monotime.Now()
	queuedAfter(t, tr, now, protocol.ECNNon, 0, 2)
	tr.RequestImmediateAck()
	queuedAfter(t, tr, now, protocol.ECNNon, 3)
	ack := tr.GetAckFrame(now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PacketNumber(3), ack.LargestAcked())
	// the late packet 1 was reported missing, so it is acknowledged right away (draft 6.2)
	require.Equal(t, []bool{true}, queuedAfter(t, tr, now, protocol.ECNNon, 1))
}

func TestReceivedPacketHandlerAckFrequencyFrames(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	require.True(t, h.ReceivedAckFrequency(&wire.AckFrequencyFrame{
		SequenceNumber: 1, AckElicitingThreshold: 3, RequestMaxAckDelay: 10 * time.Millisecond, ReorderingThreshold: 1,
	}))
	now := monotime.Now()
	for pn := protocol.PacketNumber(0); pn < 3; pn++ {
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	}
	require.Equal(t, now.Add(10*time.Millisecond), h.GetAlarmTimeout())
	require.NoError(t, h.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	h.ReceivedImmediateAck()
	require.NoError(t, h.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
}
