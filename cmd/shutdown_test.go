package cmd

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Cancelling the context is what a SIGINT/SIGTERM does to the run: it must
// end, and what was recorded must be pushed on the way out.
func TestRootFlushesMetricsWhenCancelled(t *testing.T) {
	var exports atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/metrics" {
			exports.Add(1)
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(collector.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	health := ln.Addr().String()
	require.NoError(t, ln.Close())

	// The export interval is far longer than the test, so an export can only
	// come from the shutdown.
	path := filepath.Join(t.TempDir(), "smb-exporter.yaml")
	require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`
ss: ["true"]
health:
  endpoint: %q
otel:
  exporters:
    otlp/test:
      protocol: http
      endpoint: %q
      interval: 1h
  providers:
    meter:
      exporters: [otlp/test]
`, health, collector.URL)), 0o600))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- NewCmdRoot().Run(ctx, []string{"--config", path}) }()

	// Ready means the first sample has been recorded.
	require.Eventually(t, func() bool {
		res, err := http.Get("http://" + health + "/readyz")
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	}, 10*time.Second, 20*time.Millisecond)
	require.Zero(t, exports.Load())

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("run did not end after its context was cancelled")
	}
	require.Positive(t, exports.Load(), "metrics must be exported on shutdown")
}
