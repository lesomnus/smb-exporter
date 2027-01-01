package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A health endpoint that cannot be bound must fail the run with the listen
// error instead of stopping the exporter without a reason.
func TestRootReturnsHealthListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	path := filepath.Join(t.TempDir(), "smb-exporter.yaml")
	require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`
ss: ["true"]
health:
  endpoint: %q
otel:
  providers:
    meter: {}
`, ln.Addr().String())), 0o600))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	err = NewCmdRoot().Run(ctx, []string{"--config", path})
	require.Error(t, err)
	require.NoError(t, ctx.Err(), "run must end because of the listen error, not the test timeout")

	var op_err *net.OpError
	require.ErrorAs(t, err, &op_err)
	require.Equal(t, "listen", op_err.Op)
}
