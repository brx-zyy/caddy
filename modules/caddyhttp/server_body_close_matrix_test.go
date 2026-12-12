package caddyhttp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// TestSecurityHTTP1EarlyBodyCloseMatrix isolates the interaction between
// Caddy's request-body idle-timeout wrapper and net/http's HTTP/1 body drain.
// Each case sends the entire body before reading the early response, then
// checks whether a subsequent request is safely handled or the connection is
// closed. It deliberately accepts connection closure as safe behavior.
func TestSecurityHTTP1EarlyBodyCloseMatrix(t *testing.T) {
	for _, timeoutEnabled := range []bool{false, true} {
		for _, fullDuplex := range []bool{false, true} {
			for _, chunked := range []bool{false, true} {
				name := fmt.Sprintf("idle_timeout=%t/full_duplex=%t/chunked=%t", timeoutEnabled, fullDuplex, chunked)
				t.Run(name, func(t *testing.T) {
					secondRequest := make(chan struct{}, 1)
					server := &Server{
						EnableFullDuplex: fullDuplex,
						logger:           zap.NewNop(),
						errorLogger:      zap.NewNop(),
						primaryHandlerChain: HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
							switch r.URL.Path {
							case "/early":
								buf := make([]byte, 1024)
								if _, err := io.ReadFull(r.Body, buf); err != nil {
									return fmt.Errorf("read initial request body: %w", err)
								}
								if err := r.Body.Close(); err != nil {
									return fmt.Errorf("close request body: %w", err)
								}
								w.Header().Set("Content-Length", "0")
								w.WriteHeader(http.StatusLocked)
							case "/second":
								secondRequest <- struct{}{}
								w.Header().Set("Content-Length", "0")
								w.WriteHeader(http.StatusNoContent)
							default:
								return Error(http.StatusNotFound, nil)
							}
							return nil
						}),
					}
					if timeoutEnabled {
						server.ReadIdleTimeout = caddy.Duration(time.Minute)
					}
					ts := httptest.NewServer(http.HandlerFunc(server.ServeHTTP))
					t.Cleanup(ts.Close)

					conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
					require.NoError(t, err)
					t.Cleanup(func() { _ = conn.Close() })
					require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
					reader := bufio.NewReader(conn)

					body := string(bytes.Repeat([]byte{'a'}, 1<<20))
					if chunked {
						_, err = fmt.Fprintf(conn, "PUT /early HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", ts.Listener.Addr(), len(body), body)
					} else {
						_, err = fmt.Fprintf(conn, "PUT /early HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), len(body), body)
					}
					require.NoError(t, err)

					first, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPut})
					require.NoError(t, err)
					require.Equal(t, http.StatusLocked, first.StatusCode)
					require.NoError(t, first.Body.Close())

					_, _ = fmt.Fprintf(conn, "GET /second HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", ts.Listener.Addr())
					second, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
					if err != nil {
						if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
							return
						}
						if netErr, ok := err.(net.Error); ok && !netErr.Timeout() {
							return
						}
						t.Fatalf("read second response: %v", err)
					}
					defer second.Body.Close()
					require.Equal(t, http.StatusNoContent, second.StatusCode)
					select {
					case <-secondRequest:
					case <-time.After(time.Second):
						t.Fatal("second request was not handled")
					}
				})
			}
		}
	}
}
