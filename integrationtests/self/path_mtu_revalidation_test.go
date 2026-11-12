package self_test

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

type mtuDropConn struct {
	*net.UDPConn
	limit atomic.Int64
	drops atomic.Int64
}

func (c *mtuDropConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if len(b) > int(c.limit.Load()) {
		c.drops.Add(1)
		return len(b), nil
	}
	return c.UDPConn.WriteTo(b, a)
}

func (c *mtuDropConn) WriteMsgUDP(b, oob []byte, a *net.UDPAddr) (int, int, error) {
	if len(b) > int(c.limit.Load()) {
		c.drops.Add(1)
		return len(b), len(oob), nil
	}
	return c.UDPConn.WriteMsgUDP(b, oob, a)
}

func TestRevalidatePathMTURealQUIC(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	a, b := &mtuDropConn{UDPConn: client.(*net.UDPConn)}, &mtuDropConn{UDPConn: server.(*net.UDPConn)}
	a.limit.Store(1452)
	b.limit.Store(1452)
	trA, trB := &quic.Transport{Conn: a}, &quic.Transport{Conn: b}
	defer trA.Close()
	defer trB.Close()
	ln, err := trB.Listen(getTLSConfig(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, e := ln.Accept(ctx)
		if e == nil {
			accepted <- c
			for {
				s, e := c.AcceptStream(ctx)
				if e != nil {
					return
				}
				go io.Copy(s, s)
			}
		}
	}()
	c, err := trA.Dial(ctx, server.LocalAddr(), getTLSClientConfig(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	d := <-accepted
	defer d.CloseWithError(0, "")
	// Let discovery settle on the original path before replacing its MTU.
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 8192)
	echo := func() {
		t.Helper()
		s.SetDeadline(time.Now().Add(time.Second))
		if _, e := s.Write(payload); e != nil {
			t.Fatal(e)
		}
		if _, e := io.ReadFull(s, payload); e != nil {
			t.Fatal(e)
		}
	}
	echo()
	time.Sleep(1500 * time.Millisecond)
	echo()
	a.limit.Store(1252)
	b.limit.Store(1252)
	c.RevalidatePathMTU()
	d.RevalidatePathMTU()
	echo()
	a.limit.Store(1452)
	b.limit.Store(1452)
	c.RevalidatePathMTU()
	d.RevalidatePathMTU()
	echo()
	// A silent mid-session reduction has no path-change notification.
	time.Sleep(1500 * time.Millisecond)
	echo()
	a.limit.Store(1252)
	b.limit.Store(1252)
	s.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(s, payload); err != nil {
		t.Fatal("silent MTU decrease blackholed:", err)
	}
}
