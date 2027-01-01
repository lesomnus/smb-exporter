package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/lesomnus/smb-exporter/cmd"
)

func main() {
	// Cancel the run on SIGINT/SIGTERM so the deferred shutdowns flush what is
	// buffered. Once cancelled the default action is restored: a second signal
	// ends a shutdown that does not finish.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)

	c := cmd.NewCmdRoot()
	if err := c.Run(ctx, os.Args[1:]); err != nil {
		fmt.Println("app exited with error:", err)
		os.Exit(1)
	}
}
