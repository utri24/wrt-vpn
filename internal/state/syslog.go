package state

import (
	"fmt"
	"log/syslog"
	"strings"
)

// Syslog tags. fleet-watch parses only the first; the shadow tag exists so
// shadow decisions never look like real switches.
const (
	SyslogTag       = "wrt-priority"
	SyslogTagShadow = "wrt-priority-shadow"
)

// LineWriter writes one syslog line (LOG_DAEMON|LOG_NOTICE in the real impl).
type LineWriter interface {
	WriteLine(tag, msg string) error
}

// SwitchLogger formats and writes switch lines.
type SwitchLogger struct {
	W      LineWriter
	Shadow bool
}

// Tag returns the syslog tag in use.
func (l SwitchLogger) Tag() string {
	if l.Shadow {
		return SyslogTagShadow
	}
	return SyslogTag
}

// FormatSwitch renders the message part: "<net> <old> -> <new> reason=<r>".
// Whitespace inside reason is replaced so fleet-watch's \S+ matches. New
// reasons include fail-open and fail-open-recover.
func FormatSwitch(net, old, new, reason string) string {
	reason = strings.Join(strings.Fields(reason), "-")
	return fmt.Sprintf("%s %s -> %s reason=%s", net, old, new, reason)
}

// Switch writes one switch line.
func (l SwitchLogger) Switch(net, old, new, reason string) error {
	if l.W == nil {
		return nil
	}
	return l.W.WriteLine(l.Tag(), FormatSwitch(net, old, new, reason))
}

// sysWriter is the real LineWriter; one syslog connection per tag.
type sysWriter struct {
	cache map[string]*syslog.Writer
}

// NewSyslogWriter returns the real log/syslog LineWriter (LOG_DAEMON|LOG_NOTICE).
func NewSyslogWriter() LineWriter { return &sysWriter{cache: map[string]*syslog.Writer{}} }

func (s *sysWriter) WriteLine(tag, msg string) error {
	w, ok := s.cache[tag]
	if !ok {
		var err error
		w, err = syslog.New(syslog.LOG_DAEMON|syslog.LOG_NOTICE, tag)
		if err != nil {
			return err
		}
		s.cache[tag] = w
	}
	return w.Notice(msg)
}
