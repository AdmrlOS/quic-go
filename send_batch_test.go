package quic

import (
	"github.com/AdmrlOS/quic-go/internal/protocol"
	"testing"
)

// The batch path is optional, preserving custom sendConn implementations.
func TestSendQueueUsesBatchWithoutGSO(t *testing.T) {
	conn := &batchTestConn{}
	q := newSendQueue(conn).(*sendQueue)
	for i := 0; i < 3; i++ {
		b := getPacketBuffer()
		b.Data = append(b.Data, byte(i))
		q.Send(b, 0, protocol.ECNNon)
	}
	close(q.closeCalled)
	if err := q.Run(); err != nil {
		t.Fatal(err)
	}
	if conn.count != 3 || conn.calls != 1 {
		t.Fatalf("packets=%d calls=%d", conn.count, conn.calls)
	}
}

type batchTestConn struct {
	*MockSendConn
	count, calls int
}

func (c *batchTestConn) Write(_ []byte, _ uint16, _ protocol.ECN) error { return nil }
func (c *batchTestConn) WriteBatch(entries []queueEntry) error {
	c.calls++
	c.count += len(entries)
	return nil
}
