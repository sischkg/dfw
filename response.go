package dfw

import (
	"time"

	"github.com/sischkg/dnsmsg"
)

// ResponseWriter is how a Handler sends its response. Exactly one terminal
// action should be taken per query on the normal path: a call to Reply (one or
// more times for AXFR), ReplyRaw, or Drop. Delay may be set before the
// terminal action. If the handler takes no action and returns nil, the
// framework sends its default response for the query (NOERROR with the
// question echoed is not assumed; see DefaultResponseConfig).
type ResponseWriter interface {
	// Reply sends m as the response. The framework sets the section counts
	// from m's sections, enforces the EDNS(0) size limit (adding the TC bit
	// and truncating when needed), and signs with TSIG when the request was
	// signed — unless suppressed by opts. Calling Reply more than once streams
	// multiple messages on the same TCP connection, as AXFR requires; on UDP
	// only the first Reply is sent.
	Reply(m *dnsmsg.Message, opts ...ReplyOption) error

	// ReplyRaw sends b verbatim with no validation or processing. On TCP the
	// caller supplies the full payload after the 2-octet length prefix; use
	// ReplyRawTCP to control the length prefix itself. This is for the
	// low-level abnormal-response interface (docs/api-design.md §3).
	ReplyRaw(b []byte) error

	// ReplyRawTCP sends, on a TCP connection, the given 2-octet length prefix
	// followed by b verbatim. The prefix may disagree with len(b). On UDP it
	// behaves like ReplyRaw(b) (the length prefix is not used on UDP).
	ReplyRawTCP(length uint16, b []byte) error

	// Delay delays the next send by d. It may be called before Reply,
	// ReplyRaw or ReplyRawTCP.
	Delay(d time.Duration)

	// Drop sends no response at all.
	Drop()

	// Request returns the request being answered.
	Request() *Request
}

// ReplyOption suppresses part of the framework's response normalization for a
// single Reply call. Every normalization step is on by default; these options
// turn individual steps off for the abnormal-response interface.
type ReplyOption func(*replyOptions)

type replyOptions struct {
	noCountFixup bool
	noEDNS       bool
	noTSIG       bool
}

// WithoutCountFixup suppresses setting the section counts from the message's
// sections, so the counts the handler put in the header are written as-is.
func WithoutCountFixup() ReplyOption {
	return func(o *replyOptions) { o.noCountFixup = true }
}

// WithoutEDNS suppresses EDNS(0) processing: the size-limit check, the TC bit
// and truncation are not applied.
func WithoutEDNS() ReplyOption {
	return func(o *replyOptions) { o.noEDNS = true }
}

// WithoutTSIG suppresses signing the response with TSIG even when the request
// was signed.
func WithoutTSIG() ReplyOption {
	return func(o *replyOptions) { o.noTSIG = true }
}

// WithoutNormalize suppresses all of the above: the message is converted to
// wire format with no count fixup, no EDNS handling and no TSIG signing.
func WithoutNormalize() ReplyOption {
	return func(o *replyOptions) {
		o.noCountFixup = true
		o.noEDNS = true
		o.noTSIG = true
	}
}

func buildReplyOptions(opts []ReplyOption) replyOptions {
	var o replyOptions
	for _, fn := range opts {
		fn(&o)
	}
	return o
}
