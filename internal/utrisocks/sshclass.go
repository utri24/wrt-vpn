package utrisocks

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// stderrTailMax bounds the captured ssh stderr.
const stderrTailMax = 2048

// localMarkers are ssh stderr fragments (lower case) that prove an exit 255
// was caused on this host: the local dynamic-forward bind, or an identity or
// configuration file problem. Remote-path messages (could not resolve
// hostname, host key verification failed, connection refused / timed out /
// closed / reset, no route, permission denied (publickey) without a local
// key problem) are deliberately absent: they are evidence about the path.
var localMarkers = []string{
	"address already in use",
	"cannot listen to port",
	"could not request local forwarding",
	"load key",
	"bad permissions",
	"unprotected private key",
	"not accessible",
	"no such file or directory",
	"invalid format",
	"bad configuration option",
	"unsupported option",
	"unknown option",
}

// SSHStderrLocal reports whether ssh's stderr shows a local cause.
func SSHStderrLocal(stderr string) bool {
	l := strings.ToLower(stderr)
	for _, m := range localMarkers {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

// SSHStderrHostKey reports whether ssh's stderr shows a failed host-key
// verification (unknown or changed server key under StrictHostKeyChecking).
func SSHStderrHostKey(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "host key verification failed")
}

// CheckReadableFile verifies a configuration file ssh reads (known_hosts): it
// must exist, be a regular file and be readable by this process.
func CheckReadableFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// tailNote renders a stderr tail for an error message: last lines only,
// bounded, with any line that could carry key material dropped.
func tailNote(tail string) string {
	tail = SanitizeStderr(tail)
	if tail == "" {
		return ""
	}
	return ": " + tail
}

// SanitizeStderr keeps the last few non-empty lines, drops lines that look
// like key material, and bounds the result.
func SanitizeStderr(s string) string {
	var keep []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		u := strings.ToUpper(ln)
		if ln == "" || strings.Contains(u, "PRIVATE KEY") || strings.Contains(u, "BEGIN ") {
			continue
		}
		keep = append(keep, ln)
	}
	if len(keep) > 3 {
		keep = keep[len(keep)-3:]
	}
	out := strings.Join(keep, " | ")
	if len(out) > 300 {
		out = out[len(out)-300:]
	}
	return out
}

// CheckKeyFile verifies the identity file the way ssh will: it must exist,
// be a regular file, be readable by this process and not be accessible to
// group or others (ssh refuses such keys with "bad permissions").
func CheckKeyFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: bad permissions %04o", path, st.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// tailBuffer keeps the last stderrTailMax bytes written.
type tailBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > stderrTailMax {
		t.b = append([]byte(nil), t.b[len(t.b)-stderrTailMax:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}
