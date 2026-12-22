package rpc

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestWebsocketDialStalledRejection checks that the dial context bounds the
// handshake when a server rejects the upgrade and then stalls mid-body.
func TestWebsocketDialStalledRejection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		// Promise a body but never send it.
		conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 1000\r\n\r\n"))
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = DialWebsocket(ctx, "ws://"+ln.Addr().String(), "")
	if err == nil {
		t.Fatal("expected dial to fail")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("dial took %v, want it bounded by the 500ms context", elapsed)
	}
}
