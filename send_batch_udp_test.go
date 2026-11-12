//go:build darwin || linux || freebsd

package quic

import (
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

func TestSendBatchUDPWithoutGSO(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	a, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	raw, e := newConn(a, true)
	if e != nil {
		t.Fatal(e)
	}
	c := newSendConn(raw, b.LocalAddr(), packetInfo{}, utils.DefaultLogger)
	var entries []queueEntry
	for i := range 4 {
		buf := getPacketBuffer()
		buf.Data = append(buf.Data, byte(10+i))
		entries = append(entries, queueEntry{buf: buf, ecn: protocol.ECNNon})
	}
	defer func() {
		for _, e := range entries {
			e.buf.Release()
		}
	}()
	if e = c.WriteBatch(entries); e != nil {
		t.Fatal(e)
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	for i := range 4 {
		buf := make([]byte, 10)
		n, _, err := b.ReadFromUDP(buf)
		if err != nil || n != 1 || buf[0] != byte(10+i) {
			t.Fatalf("packet %d n=%d err=%v data=%v", i, n, err, buf)
		}
	}
}
