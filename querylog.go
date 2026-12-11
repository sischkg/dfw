package dfw

import (
	"encoding/base64"
	"fmt"
	"io"
	"sync"

	"github.com/sischkg/dnsmsg"
)

// QueryLogFormat selects the encoding of the query/reply log.
type QueryLogFormat int

const (
	// QueryLogJSON logs each message as dnsmsg's JSON, one message per line.
	QueryLogJSON QueryLogFormat = iota
	// QueryLogBase64 logs each message as base64 of its wire format, one per
	// line.
	QueryLogBase64
)

// QueryLogConfig configures query/reply logging. Logging to it is serialized,
// so Writer need not be concurrency-safe.
type QueryLogConfig struct {
	// Writer is the destination. Required.
	Writer io.Writer
	// Format is the line encoding.
	Format QueryLogFormat
	// Queries logs received queries when true.
	Queries bool
	// Replies logs sent replies when true.
	Replies bool
}

type queryLogger struct {
	mu  sync.Mutex
	cfg QueryLogConfig
}

func newQueryLogger(cfg *QueryLogConfig) *queryLogger {
	if cfg == nil || cfg.Writer == nil {
		return nil
	}
	return &queryLogger{cfg: *cfg}
}

func (q *queryLogger) logQuery(raw dnsmsg.WireFormat, msg *dnsmsg.Message) {
	if q == nil || !q.cfg.Queries {
		return
	}
	q.write(raw, msg)
}

func (q *queryLogger) logReply(raw []byte, msg *dnsmsg.Message) {
	if q == nil || !q.cfg.Replies {
		return
	}
	q.write(raw, msg)
}

func (q *queryLogger) write(raw []byte, msg *dnsmsg.Message) {
	var line []byte
	switch q.cfg.Format {
	case QueryLogBase64:
		line = []byte(base64.StdEncoding.EncodeToString(raw))
	default:
		if msg == nil {
			// No parsed message (e.g. a raw reply); fall back to base64 so the
			// record is still captured.
			line = []byte(base64.StdEncoding.EncodeToString(raw))
		} else {
			b, err := msg.MarshalJSON()
			if err != nil {
				line = fmt.Appendf(nil, `{"error":%q}`, err.Error())
			} else {
				line = b
			}
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	_, _ = q.cfg.Writer.Write(line)
	_, _ = q.cfg.Writer.Write([]byte{'\n'})
}
