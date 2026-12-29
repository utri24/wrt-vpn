package probe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// Runner abstracts process execution so probes can be tested with a fake.
//
// Exec returns whatever stdout was produced (even on failure or kill), the
// process exit code, and a non-nil err only when the process did not run to a
// normal exit: it could not be started (ErrExec wraps the cause) or ctx ended
// first and the process was killed (err is ctx.Err(), exitCode -1).
type Runner interface {
	Exec(ctx context.Context, name string, args ...string) (stdout []byte, exitCode int, err error)
}

// ExecRunner is the os/exec Runner; ctx cancellation kills the process.
type ExecRunner struct{}

// Exec implements Runner.
func (ExecRunner) Exec(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = 500 * time.Millisecond
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), 0, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return out.Bytes(), -1, cerr
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), ee.ExitCode(), nil
	}
	return out.Bytes(), -1, err
}

// StderrRunner is implemented by runners that can also return stderr (used
// where the diagnosis lives in the error message, e.g. `ip route get`).
type StderrRunner interface {
	ExecStderr(ctx context.Context, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)
}

// ExecStderr implements StderrRunner.
func (ExecRunner) ExecStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 500 * time.Millisecond
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), errb.Bytes(), 0, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return out.Bytes(), errb.Bytes(), -1, cerr
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), errb.Bytes(), ee.ExitCode(), nil
	}
	return out.Bytes(), errb.Bytes(), -1, err
}

// Stream implements StreamRunner.
func (ExecRunner) Stream(ctx context.Context, out io.Writer, name string, args ...string) (int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = out
	cmd.WaitDelay = 500 * time.Millisecond
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return -1, cerr
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return -1, err
}
