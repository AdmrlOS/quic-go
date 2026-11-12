package quic

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/qlog"
	"github.com/AdmrlOS/quic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

func TestAdmrlDatagramExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
		expiry := time.Now().Add(time.Second)
		for range maxDatagramSendQueueLen {
			require.NoError(t, q.AddContext(context.Background(), &wire.DatagramFrame{Data: []byte("stale")}, expiry))
		}
		done := make(chan error, 1)
		go func() {
			done <- q.AddContext(context.Background(), &wire.DatagramFrame{}, time.Now().Add(2*time.Second))
		}()
		synctest.Wait()
		time.Sleep(time.Second)
		require.Nil(t, q.Peek())
		require.Equal(t, uint64(maxDatagramSendQueueLen), q.expired.Load())
		require.NoError(t, <-done)
		require.NotNil(t, q.Peek())
	})
}

func TestAdmrlDatagramAdmissionDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
		for range maxDatagramSendQueueLen {
			require.NoError(t, q.Add(&wire.DatagramFrame{}))
		}
		require.ErrorIs(t, q.AddContext(context.Background(), &wire.DatagramFrame{}, time.Now().Add(time.Second)), context.DeadlineExceeded)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, q.AddContext(ctx, &wire.DatagramFrame{}, time.Time{}), context.Canceled)
	})
}

func TestAdmrlExpiryWakesAllWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var recorder events.Recorder
		q := newDatagramQueue(func() {}, utils.DefaultLogger, &recorder)
		expiry := time.Now().Add(time.Second)
		for range maxDatagramSendQueueLen {
			require.NoError(t, q.AddContext(context.Background(), &wire.DatagramFrame{}, expiry))
		}
		done := make(chan error, maxDatagramSendQueueLen)
		for range maxDatagramSendQueueLen {
			go func() { done <- q.Add(&wire.DatagramFrame{}) }()
		}
		synctest.Wait()
		time.Sleep(time.Second)
		require.Nil(t, q.Peek())
		synctest.Wait()
		require.Len(t, done, maxDatagramSendQueueLen)
		require.Len(t, recorder.Events(qlog.DatagramDropped{}), maxDatagramSendQueueLen)
		for range maxDatagramSendQueueLen {
			require.NoError(t, <-done)
		}
	})
}
