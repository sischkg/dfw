package dfw

// Handler responds to a DNS query.
//
// ServeDNS is called for every query the framework parses. The handler writes
// the response through w (see ResponseWriter). The normal path is w.Reply with
// a *dnsmsg.Message the handler builds; low-level paths (raw bytes, delay,
// drop) are also on ResponseWriter.
//
// If ServeDNS returns a non-nil error and the handler has not written any
// response, the framework sends its default error response (SERVFAIL by
// default; see DefaultResponseConfig). If the handler has already written a
// response, a returned error is logged but does not change what was sent.
type Handler interface {
	ServeDNS(w ResponseWriter, r *Request) error
}

// HandlerFunc adapts a function to a Handler.
type HandlerFunc func(w ResponseWriter, r *Request) error

// ServeDNS calls f(w, r).
func (f HandlerFunc) ServeDNS(w ResponseWriter, r *Request) error {
	return f(w, r)
}
