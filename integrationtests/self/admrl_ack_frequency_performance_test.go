//go:build !race

package self_test

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

// Real UDP sockets on the loopback interface: decimated ACKs must not cost throughput.
func TestAckFrequencyLoopbackThroughput(t *testing.T) {
	if os.Getenv("QUIC_GO_PERF") != "1" {
		t.Skip("loopback performance comparison is opt-in; set QUIC_GO_PERF=1 on a quiet host")
	}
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
