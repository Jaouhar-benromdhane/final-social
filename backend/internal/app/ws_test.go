package app

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RFC 6455 section 1.3 gives a reference key/accept pair: the hand-written
// handshake must reproduce it exactly.
func TestWebSocketAcceptKeyMatchesRFC6455(t *testing.T) {
	got := webSocketAccept("dGhlIHNhbXBsZSBub25jZQ==")
	if want := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="; got != want {
		t.Fatalf("webSocketAccept = %q, want %q", got, want)
	}
}

func TestWebSocketRequiresSession(t *testing.T) {
	env := newTestEnv(t)
	if rec := env.get("/api/ws", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// dialWS opens a real TCP connection and performs the WebSocket upgrade.
func dialWS(t *testing.T, srv *httptest.Server, u testUser) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	fmt.Fprintf(conn, "GET /api/ws HTTP/1.1\r\nHost: test\r\nUpgrade: websocket\r\n"+
		"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: %s=%s\r\n\r\n",
		sessionCookieName, u.Cookie.Value)

	r := bufio.NewReader(conn)
	status, _ := r.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade refused: %s", status)
	}
	for { // skip the remaining handshake headers
		if line, _ := r.ReadString('\n'); line == "\r\n" {
			break
		}
	}
	return conn, r
}

// readTextFrame reads one unmasked server → client text frame (payload < 64 KiB).
func readTextFrame(t *testing.T, conn net.Conn, r *bufio.Reader) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		t.Fatalf("no frame received: %v", err)
	}
	n := int(head[1] & 0x7F)
	if n == 126 {
		ext := make([]byte, 2)
		_, _ = io.ReadFull(r, ext)
		n = int(binary.BigEndian.Uint16(ext))
	}
	payload := make([]byte, n)
	_, _ = io.ReadFull(r, payload)
	return payload
}

// End to end: a follow request on a private profile is pushed to the target
// through the WebSocket, without any HTTP polling.
func TestFollowRequestIsPushedInRealTime(t *testing.T) {
	env := newTestEnv(t)
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	alice := env.register("alice@test.com", "Alice", "A", "public")
	bob := env.register("bob@test.com", "Bob", "B", "private")

	conn, reader := dialWS(t, srv, bob) // Bob is connected and waiting
	env.postJSON("/api/follows/request", target(bob.ID), alice.Cookie)

	var msg map[string]any
	if err := json.Unmarshal(readTextFrame(t, conn, reader), &msg); err != nil {
		t.Fatal(err)
	}
	if msg["type"] == nil {
		t.Fatalf("unexpected WebSocket message: %v", msg)
	}
	t.Logf("pushed to Bob in real time: type=%v", msg["type"])
}
