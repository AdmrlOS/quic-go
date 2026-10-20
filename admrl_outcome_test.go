package quic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go/internal/protocol"
	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestAdmrlDatagramOutcomes(t *testing.T) {
	for _, outcome := range []DatagramOutcome{DatagramExpired, DatagramPacketized, DatagramDiscarded} {
		t.Run(string(rune('0'+outcome)), func(t *testing.T) {
			q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
			var got []DatagramOutcome
			f := &wire.DatagramFrame{OnOutcome: func(v uint8) { got = append(got, DatagramOutcome(v)); _ = q.expired.Load() }}
			expiry := time.Time{}
			if outcome == DatagramExpired {
				expiry = time.Now().Add(time.Hour)
			}
			require.NoError(t, q.AddContext(context.Background(), f, expiry))
			switch outcome {
			case DatagramExpired:
				f.ExpiresAt = time.Now().Add(-time.Second)
				require.Nil(t, q.Peek())
				require.Nil(t, q.Peek())
			case DatagramPacketized:
				require.Same(t, f, q.Peek())
				q.Pop()
			case DatagramDiscarded:
				q.CloseWithError(errors.New("closed"))
			}
			require.Equal(t, []DatagramOutcome{outcome}, got)
		})
	}
}

func TestAdmrlSendStreamAcknowledged(t *testing.T) {
	sender := NewMockStreamSender(gomock.NewController(t))
	sender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
	sender.EXPECT().onHasStreamRetransmission(gomock.Any(), gomock.Any())
	sender.EXPECT().onStreamCompleted(gomock.Any()).Times(1)
	s := newSendStream(context.Background(), 2, sender, newTestStreamFlowControllerWithSendWindow(2, protocol.MaxByteCount), false)
	require.NoError(t, s.TryWriteAll([]byte("payload")))
	require.NoError(t, s.Close())
	select {
	case <-s.Acknowledged():
		t.Fatal("Close is not acknowledgment")
	default:
	}
	f, _, _ := s.popStreamFrame(1200, protocol.Version1)
	require.NotNil(t, f.Frame)
	f.Handler.OnLost(f.Frame)
	select {
	case <-s.Acknowledged():
		t.Fatal("loss is not acknowledgment")
	default:
	}
	retry, _ := s.popRetransmissionFrame(1200, protocol.Version1)
	retry.Handler.OnAcked(retry.Frame)
	select {
	case <-s.Acknowledged():
	default:
		t.Fatal("all data and FIN acknowledged")
	}
}

func TestAdmrlResetNeverAcknowledged(t *testing.T) {
	sender := NewMockStreamSender(gomock.NewController(t))
	sender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any())
	sender.EXPECT().onStreamCompleted(gomock.Any())
	s := newSendStream(context.Background(), 2, sender, newTestStreamFlowControllerWithSendWindow(2, protocol.MaxByteCount), false)
	s.CancelWrite(0x100)
	f, _, _ := s.getControlFrame(0)
	f.Handler.OnAcked(f.Frame)
	select {
	case <-s.Acknowledged():
		t.Fatal("reset acknowledgment is not data acknowledgment")
	default:
	}
}
