package native

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if Serve() {
		return
	}
	os.Exit(m.Run())
}

func TestWorkerFailureAndDeadline(t *testing.T) {
	w := worker{request{Engine: "unknown"}, 10 * time.Second}
	if err := w.Update(context.Background()); err == nil {
		t.Fatal("unexpected success")
	}
	w.timeout = time.Nanosecond
	if err := w.Update(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
