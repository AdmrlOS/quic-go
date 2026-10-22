package self_test

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/quic-go"
	"github.com/AdmrlOS/quic-go/qlog"
	"github.com/AdmrlOS/quic-go/qlogwriter"
	"github.com/AdmrlOS/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

const (
	// asymmetric link, like a satellite terminal: fast downlink, slow uplink
	ackFrequencyDownlinkBps = 50_000_000
	ackFrequencyUplinkBps   = 5_000_000
	// bytes added to every datagram for the IP and UDP headers
	ipUDPOverhead = 28
)

// serializingRouter models the transmission time of each datagram on a capped link. SendPacket blocks until the
// datagram has left the link (back-pressure, as a NIC with a full queue would), then the link adds its latency.
// It counts the bytes sent towards the server (uplink of the client).
type serializingRouter struct {
	simnet.PerfectRouter
	server net.Addr

	mu sync.Mutex
	// drop the n-th, 2n-th, ... datagram towards the client (0: no loss)
	dropEveryNthToClient int
	toClientCount        int
	// drop everything towards the client in [blackholeFrom, blackholeTo)
	blackholeFrom, blackholeTo time.Time

	nextFree      map[string]time.Time
	uplinkBytes   int
	downlinkBytes int
}

func (r *serializingRouter) SendPacket(p simnet.Packet) error {
	bps := ackFrequencyDownlinkBps
	toServer := p.To.String() == r.server.String()
	size := len(p.Data) + ipUDPOverhead
	r.mu.Lock()
	if !toServer {
		r.toClientCount++
		if (r.dropEveryNthToClient > 0 && r.toClientCount%r.dropEveryNthToClient == 0) ||
			(!r.blackholeFrom.IsZero() && !time.Now().Before(r.blackholeFrom) && time.Now().Before(r.blackholeTo)) {
			r.mu.Unlock()
			return nil
		}
	}
	if toServer {
		bps = ackFrequencyUplinkBps
		r.uplinkBytes += size
	} else {
		r.downlinkBytes += size
	}
	if r.nextFree == nil {
		r.nextFree = make(map[string]time.Time)
	}
	now := time.Now()
	start := now
	if next := r.nextFree[p.To.String()]; next.After(now) {
		start = next
	}
	done := start.Add(time.Duration(size) * 8 * time.Second / time.Duration(bps))
	r.nextFree[p.To.String()] = done
	r.mu.Unlock()
	time.Sleep(done.Sub(now))
	return r.PerfectRouter.SendPacket(p)
}

type ackFrequencyResult struct {
	uplinkBytes, downlinkBytes int

	ackPacketsPerDataPacket float64
	ackFrequencyFrames      int
	immediateAckFrames      int
	elapsed                 time.Duration
}

func countFrames(pkts []packet) (ackFrequency, immediateAck int) {
	for _, p := range pkts {
		for _, f := range p.frames {
			switch f.Frame.(type) {
			case *qlog.AckFrequencyFrame:
				ackFrequency++
			case *qlog.ImmediateAckFrame:
				immediateAck++
			}
		}
	}
	return
}

// downloadWithAckFrequency downloads data from the server and measures how many packets the
// receiving client sent per packet it received (almost all of them being ACK-only packets).
func downloadWithAckFrequency(t *testing.T, rtt time.Duration, data []byte, serverAF, clientAF bool, policy quic.AckFrequencyPolicy, setup ...func(*serializingRouter)) (ackFrequencyResult, *packetCounter) {
	t.Helper()
	var res ackFrequencyResult
	var clientCounter *packetCounter
	synctest.Test(t, func(t *testing.T) {
		router := &serializingRouter{server: &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}}
		for _, f := range setup {
			f(router)
		}
		clientConn, serverConn, closeFn := newSimnetLinkWithRouter(t, rtt, router)
		defer closeFn(t)

		serverCounter, serverTrace := newPacketTracer()
		ln, err := quic.Listen(serverConn, getTLSConfig(), getQuicConfig(&quic.Config{
			EnableAckFrequency: serverAF,
			AckFrequencyPolicy: policy,
			Tracer:             func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return serverTrace },
		}))
		require.NoError(t, err)
		defer ln.Close()
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			str, err := conn.OpenStream()
			if err != nil {
				return
			}
			str.Write(data)
			str.Close()
			select {
			case <-conn.Context().Done():
			case <-stop:
				conn.CloseWithError(0, "")
			}
		}()

		var clientTrace qlogwriter.Trace
		clientCounter, clientTrace = newPacketTracer()
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		start := time.Now()
		conn, err := quic.Dial(ctx, clientConn, serverConn.LocalAddr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
			EnableAckFrequency: clientAF,
			Tracer:             func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return clientTrace },
		}))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		str, err := conn.AcceptStream(ctx)
		require.NoError(t, err)
		got, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, data, got)
		res.elapsed = time.Since(start)
		router.mu.Lock()
		res.uplinkBytes, res.downlinkBytes = router.uplinkBytes, router.downlinkBytes
		router.mu.Unlock()

		sent := len(clientCounter.getSentShortHeaderPackets())
		rcvd := len(clientCounter.getRcvdShortHeaderPackets())
		res.ackPacketsPerDataPacket = float64(sent) / float64(rcvd)
		a, b := countFrames(serverCounter.getSentShortHeaderPackets())
		res.ackFrequencyFrames, res.immediateAckFrames = a, b
		// the receiver, with its tiny send window, has nothing to decimate
		ca, _ := countFrames(clientCounter.getSentShortHeaderPackets())
		require.Zero(t, ca)
	})
	return res, clientCounter
}

func TestAckFrequencyReducesAckPackets(t *testing.T) {
	data := GeneratePRData(16 << 20)
	for _, rtt := range []time.Duration{20 * time.Millisecond, 250 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			base, _ := downloadWithAckFrequency(t, rtt, data, false, false, nil)
			on, _ := downloadWithAckFrequency(t, rtt, data, true, true, nil)
			t.Logf("RTT %s: ACK packets per data packet: without extension %.3f (%s, uplink %d B), with extension %.3f (%s, uplink %d B); ACK_FREQUENCY frames sent: %d",
				rtt, base.ackPacketsPerDataPacket, base.elapsed, base.uplinkBytes, on.ackPacketsPerDataPacket, on.elapsed, on.uplinkBytes, on.ackFrequencyFrames)

			// RFC 9000 cadence: an ACK for every 2nd packet
			require.InDelta(t, 0.5, base.ackPacketsPerDataPacket, 0.1)
			require.Zero(t, base.ackFrequencyFrames+base.immediateAckFrames)

			require.Positive(t, on.ackFrequencyFrames)
			// Default policy: up to 16 packets per ACK
			require.Less(t, on.ackPacketsPerDataPacket, 0.2)
			require.Less(t, on.ackPacketsPerDataPacket, base.ackPacketsPerDataPacket/2.5)
			// decimating ACKs must not slow the transfer down
			require.LessOrEqual(t, on.elapsed, base.elapsed+base.elapsed/10)
		})
	}
}

func TestAckFrequencyOffAgainstPeerWithoutExtension(t *testing.T) {
	data := GeneratePRData(4 << 20)
	rtt := 50 * time.Millisecond
	base, _ := downloadWithAckFrequency(t, rtt, data, false, false, nil)
	for name, tc := range map[string]struct{ server, client bool }{
		"only server enabled": {true, false},
		"only client enabled": {false, true},
	} {
		t.Run(name, func(t *testing.T) {
			res, _ := downloadWithAckFrequency(t, rtt, data, tc.server, tc.client, nil)
			// no frames, and the same ACK cadence as without the extension
			require.Zero(t, res.ackFrequencyFrames+res.immediateAckFrames)
			require.InDelta(t, base.ackPacketsPerDataPacket, res.ackPacketsPerDataPacket, 0.02)
		})
	}
}

func TestAckFrequencyCustomPolicy(t *testing.T) {
	data := GeneratePRData(4 << 20)
	var calls int
	policy := func(s quic.AckFrequencyState) quic.AckFrequencyRequest {
		calls++
		require.NotZero(t, s.CongestionWindow)
		return quic.AckFrequencyRequest{AckElicitingThreshold: 7, MaxAckDelay: 10 * time.Millisecond, ReorderingThreshold: 3}
	}
	res, _ := downloadWithAckFrequency(t, 50*time.Millisecond, data, true, true, policy)
	require.Positive(t, calls)
	// the policy asks for the same thing every time: only a single frame is sent
	require.Equal(t, 1, res.ackFrequencyFrames)
	require.Less(t, res.ackPacketsPerDataPacket, 0.2)
}

func TestAckFrequencyWithLoss(t *testing.T) {
	data := GeneratePRData(8 << 20)
	lossy := func(r *serializingRouter) { r.dropEveryNthToClient = 100 }
	for _, rtt := range []time.Duration{20 * time.Millisecond, 250 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			base, _ := downloadWithAckFrequency(t, rtt, data, false, false, nil, lossy)
			on, _ := downloadWithAckFrequency(t, rtt, data, true, true, nil, lossy)
			t.Logf("RTT %s, 1%% loss: ACK packets per data packet %.3f -> %.3f, time %s -> %s", rtt,
				base.ackPacketsPerDataPacket, on.ackPacketsPerDataPacket, base.elapsed, on.elapsed)
			// under 1% loss, windows are small and loss recovery asks for the RFC 9000 cadence, so the saving is smaller
			require.Less(t, on.ackPacketsPerDataPacket, base.ackPacketsPerDataPacket*9/10)
			// loss detection must keep working with decimated ACKs
			require.LessOrEqual(t, on.elapsed, base.elapsed+base.elapsed/4)
		})
	}
}

func TestAckFrequencyImmediateAckOnPTO(t *testing.T) {
	data := GeneratePRData(8 << 20)
	// a 300 ms outage of the downlink makes the server time out and send PTO probes
	blackhole := func(r *serializingRouter) {
		r.blackholeFrom = time.Now().Add(400 * time.Millisecond)
		r.blackholeTo = r.blackholeFrom.Add(300 * time.Millisecond)
	}
	off, _ := downloadWithAckFrequency(t, 50*time.Millisecond, data, false, false, nil, blackhole)
	require.Zero(t, off.immediateAckFrames)
	on, _ := downloadWithAckFrequency(t, 50*time.Millisecond, data, true, true, nil, blackhole)
	t.Logf("IMMEDIATE_ACK frames sent by the server: %d; time %s -> %s", on.immediateAckFrames, off.elapsed, on.elapsed)
	require.Positive(t, on.immediateAckFrames)
	require.LessOrEqual(t, on.elapsed, off.elapsed+off.elapsed/4)
}

// Real UDP sockets on the loopback interface: decimated ACKs must not cost throughput.
func TestAckFrequencyLoopbackThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk transfer")
	}
	data := GeneratePRData(64 << 20)
	run := func(enabled bool) (mbps float64, ackPerData float64) {
		_, serverTrace := newPacketTracer()
		clientCounter, clientTrace := newPacketTracer()
		ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{
			EnableAckFrequency: enabled,
			Tracer:             func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return serverTrace },
		}))
		require.NoError(t, err)
		defer ln.Close()
		go func() {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			str, err := conn.OpenStream()
			if err != nil {
				return
			}
			str.Write(data)
			str.Close()
			<-conn.Context().Done()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
			EnableAckFrequency: enabled,
			Tracer:             func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return clientTrace },
		}))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		str, err := conn.AcceptStream(ctx)
		require.NoError(t, err)
		start := time.Now()
		n, err := io.Copy(io.Discard, str)
		require.NoError(t, err)
		require.Equal(t, int64(len(data)), n)
		elapsed := time.Since(start)
		sent, rcvd := len(clientCounter.getSentShortHeaderPackets()), len(clientCounter.getRcvdShortHeaderPackets())
		return float64(n) * 8 / elapsed.Seconds() / 1e6, float64(sent) / float64(rcvd)
	}
	best := func(enabled bool) (mbps, ratio float64) {
		for range 3 {
			m, r := run(enabled)
			if m > mbps {
				mbps, ratio = m, r
			}
		}
		return
	}
	baseMbps, baseRatio := best(false)
	onMbps, onRatio := best(true)
	t.Logf("loopback 64 MiB, best of 3: without extension %.0f Mbit/s (%.3f ACK packets per data packet), with extension %.0f Mbit/s (%.3f)",
		baseMbps, baseRatio, onMbps, onRatio)
	require.GreaterOrEqual(t, onMbps, baseMbps*0.8)
	require.Less(t, onRatio, baseRatio)
}
