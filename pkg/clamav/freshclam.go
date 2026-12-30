package clamav

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// RefreshDefinitions can bootstrap an empty database before New is called.
func RefreshDefinitions(ctx context.Context, dir string, log io.Writer) error {
	if dir == "" {
		return fmt.Errorf("missing ClamAV database directory")
	}
	if GetVersion() == "disabled" {
		return fmt.Errorf("ClamAV unavailable in this build")
	}
	return runFreshClam(ctx, dir, log)
}

func runFreshClam(ctx context.Context, dir string, log io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "freshclam", "--datadir="+dir)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("freshclam failed: %w", err)
	}
	return nil
}
