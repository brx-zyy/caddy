package fastcgi

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// TestSecurityF13 demonstrates that streamReader retains every byte in
// FastCGI STDERR records before returning the response body. It intentionally
// records the current behavior (rather than asserting a mitigation).
func TestSecurityF13UnboundedStderrCapture(t *testing.T) {
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()

	const recordPayload = 60_000
	const recordCount = 32 // 1,920,000 bytes, bounded test input.
	done := make(chan error, 1)
	go func() {
		defer peer.Close()
		payload := make([]byte, recordPayload)
		for i := 0; i < recordCount; i++ {
			h := header{Version: 1, Type: Stderr, ID: 1, ContentLength: recordPayload}
			if err := binary.Write(peer, binary.BigEndian, h); err != nil {
				done <- err
				return
			}
			if _, err := peer.Write(payload); err != nil {
				done <- err
				return
			}
		}
		body := []byte("X")
		h := header{Version: 1, Type: Stdout, ID: 1, ContentLength: uint16(len(body))}
		if err := binary.Write(peer, binary.BigEndian, h); err != nil {
			done <- err
			return
		}
		_, err := peer.Write(body)
		done <- err
	}()

	r := &streamReader{c: &client{rwc: server}}
	got := make([]byte, 1)
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatalf("reading FastCGI stdout: %v", err)
	}
	if got[0] != 'X' {
		t.Fatalf("unexpected stdout: %q", got)
	}
	if err := <-done; err != nil {
		t.Fatalf("writing FastCGI records: %v", err)
	}

	want := recordPayload * recordCount
	if r.stderr.Len() != want {
		t.Fatalf("stderr retained %d bytes; want %d", r.stderr.Len(), want)
	}
	t.Logf("SECURITY OBSERVATION: one FastCGI response caused streamReader to retain %d bytes of STDERR in memory before returning 1 byte of STDOUT", r.stderr.Len())
}
