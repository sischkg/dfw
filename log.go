package dfw

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"strings"
	"sync"
)

// SyslogFacility is a syslog facility for LogSyslog output.
type SyslogFacility int

// Syslog facilities. The zero value (SyslogDaemon) is the default.
const (
	SyslogDaemon SyslogFacility = iota // LOG_DAEMON (default)
	SyslogUser                         // LOG_USER
	SyslogLocal0
	SyslogLocal1
	SyslogLocal2
	SyslogLocal3
	SyslogLocal4
	SyslogLocal5
	SyslogLocal6
	SyslogLocal7
)

func (f SyslogFacility) priority() syslog.Priority {
	switch f {
	case SyslogUser:
		return syslog.LOG_USER
	case SyslogLocal0:
		return syslog.LOG_LOCAL0
	case SyslogLocal1:
		return syslog.LOG_LOCAL1
	case SyslogLocal2:
		return syslog.LOG_LOCAL2
	case SyslogLocal3:
		return syslog.LOG_LOCAL3
	case SyslogLocal4:
		return syslog.LOG_LOCAL4
	case SyslogLocal5:
		return syslog.LOG_LOCAL5
	case SyslogLocal6:
		return syslog.LOG_LOCAL6
	case SyslogLocal7:
		return syslog.LOG_LOCAL7
	default:
		return syslog.LOG_DAEMON
	}
}

// newLogger builds the *slog.Logger described by cfg.
func newLogger(cfg LogConfig) (*slog.Logger, error) {
	switch cfg.Output {
	case LogSyslog:
		tag := cfg.SyslogTag
		if tag == "" {
			tag = "dfw"
		}
		w, err := syslog.New(cfg.SyslogFacility.priority()|syslog.LOG_INFO, tag)
		if err != nil {
			return nil, fmt.Errorf("dfw: cannot open syslog: %w", err)
		}
		return slog.New(newSyslogHandler(w, cfg.Level)), nil
	case LogStdout:
		return slog.New(textOrJSON(os.Stdout, cfg)), nil
	default:
		return slog.New(textOrJSON(os.Stderr, cfg)), nil
	}
}

func textOrJSON(w io.Writer, cfg LogConfig) slog.Handler {
	opts := &slog.HandlerOptions{Level: cfg.Level}
	if cfg.Format == LogJSON {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

// syslogHandler is a leveled slog.Handler that writes each record to syslog at
// the severity matching the record's level.
type syslogHandler struct {
	w     *syslog.Writer
	level slog.Level
	mu    *sync.Mutex
	attrs []slog.Attr
	group string
}

func newSyslogHandler(w *syslog.Writer, level slog.Level) *syslogHandler {
	return &syslogHandler{w: w, level: level, mu: &sync.Mutex{}}
}

func (h *syslogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *syslogHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	for _, a := range h.attrs {
		writeAttr(&b, h.group, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, h.group, a)
		return true
	})
	line := b.String()

	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case r.Level >= slog.LevelError:
		return h.w.Err(line)
	case r.Level >= slog.LevelWarn:
		return h.w.Warning(line)
	case r.Level >= slog.LevelInfo:
		return h.w.Info(line)
	default:
		return h.w.Debug(line)
	}
}

func writeAttr(b *strings.Builder, group string, a slog.Attr) {
	key := a.Key
	if group != "" {
		key = group + "." + key
	}
	b.WriteByte(' ')
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(a.Value.String())
}

func (h *syslogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	nh := *h
	nh.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &nh
}

func (h *syslogHandler) WithGroup(name string) slog.Handler {
	nh := *h
	if h.group != "" {
		nh.group = h.group + "." + name
	} else {
		nh.group = name
	}
	return &nh
}
