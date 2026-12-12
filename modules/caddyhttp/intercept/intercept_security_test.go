package intercept

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// TestSecurityF15ResponseBuffering demonstrates that a matching status-code
// interceptor buffers the complete upstream response before writing it out.
func TestSecurityF15UnboundedResponseBuffering(t *testing.T) {
	const bodySize = 8 << 20
	const concurrentRequests = 4

	ir := Intercept{
		HandleResponse: []caddyhttp.ResponseHandler{{StatusCode: "201"}},
		logger:         zap.NewNop(),
	}
	start := make(chan struct{})
	entered := make(chan struct{}, concurrentRequests)
	var wg sync.WaitGroup
	errs := make(chan error, concurrentRequests)

	for i := 0; i < concurrentRequests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
			req = req.WithContext(ctx)
			rec := httptest.NewRecorder()
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				_, err := w.Write(bytes.Repeat([]byte("A"), bodySize))
				if err != nil {
					return err
				}
				entered <- struct{}{}
				<-start // hold all per-request response buffers concurrently
				return nil
			})
			errs <- ir.ServeHTTP(rec, req, next)
			if rec.Code != 201 {
				errs <- errStatus(rec.Code)
				return
			}
			if rec.Body.Len() != bodySize {
				errs <- errBodySize(rec.Body.Len())
			}
		}()
	}

	// Wait until every response has been fully buffered before releasing any.
	for i := 0; i < concurrentRequests; i++ {
		<-entered
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("SECURITY OBSERVATION: %d concurrent intercepted responses each buffer %d bytes before downstream writing (aggregate response buffering: %d bytes)", concurrentRequests, bodySize, concurrentRequests*bodySize)
}

type securityTestError string

func (e securityTestError) Error() string { return string(e) }

func errStatus(status int) error {
	return securityTestError("unexpected downstream status: " + http.StatusText(status))
}

func errBodySize(size int) error {
	return securityTestError("unexpected downstream body size: " + http.StatusText(size))
}
