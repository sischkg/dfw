package dfw

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/sischkg/dnsmsg"
)

// Server is a running DNS server. Create one with New, start it with Start and
// stop it with Shutdown.
type Server struct {
	cfg     Config
	handler Handler
	logger  *slog.Logger
	stats   *stats
	qlog    *queryLogger

	tcpSem chan struct{}

	mu           sync.Mutex
	closers      []io.Closer
	bound        []ListenConfig
	started      bool
	stopPeriodic chan struct{}
	doneCh       chan struct{}
	shutdownOnce sync.Once
	wg           sync.WaitGroup
}

// New creates a Server from cfg and handler. It does not open any sockets;
// call Start for that. handler must not be nil.
func New(cfg Config, handler Handler) (*Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("dfw: handler is nil")
	}
	cfg = cfg.withDefaults()
	logger, err := newLogger(cfg.Log)
	if err != nil {
		return nil, err
	}
	st := newStats()
	if cfg.DNSSECKeys != nil {
		cfg.DNSSECKeys.onSign = st.addDNSSECSign
	}
	s := &Server{
		cfg:          cfg,
		handler:      handler,
		logger:       logger,
		stats:        st,
		qlog:         newQueryLogger(cfg.QueryLog),
		tcpSem:       make(chan struct{}, cfg.MaxTCPConns),
		stopPeriodic: make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	return s, nil
}

// Logger returns the server's logger so handlers can log to the same stream.
func (s *Server) Logger() *slog.Logger { return s.logger }

// Stats exposes the live statistics for inspection and peak reset.
func (s *Server) Stats() *stats { return s.stats }

// DNSSECKeys returns the configured DNSSEC key store (may be nil).
func (s *Server) DNSSECKeys() *DNSSECKeyStore { return s.cfg.DNSSECKeys }

// TSIGKeys returns the configured TSIG key store (may be nil).
func (s *Server) TSIGKeys() *TSIGKeyStore { return s.cfg.TSIGKeys }

// Start opens all configured listeners and begins serving. It returns once the
// listeners are open; serving continues in the background until Shutdown. If
// any listener fails to open, those already opened are closed and the error is
// returned.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return fmt.Errorf("dfw: server already started")
	}

	for _, lc := range s.cfg.Listeners {
		var err error
		switch lc.Transport {
		case UDP:
			err = s.startUDP(lc)
		case TCP:
			err = s.startTCP(lc)
		default:
			err = fmt.Errorf("dfw: unknown transport %d", lc.Transport)
		}
		if err != nil {
			s.closeAllLocked()
			return err
		}
	}

	if err := s.startMetrics(); err != nil {
		s.closeAllLocked()
		return err
	}

	s.startPeriodicLogging()

	if !s.cfg.DisableSignals {
		s.installSignalHandler()
	}

	s.started = true
	s.logger.Info("dfw server started", slog.Int("listeners", len(s.cfg.Listeners)))
	return nil
}

// Shutdown stops the server gracefully: it closes the listeners, stops the
// metrics endpoint and periodic logging, flushes logs, and waits for serving
// goroutines to finish (bounded by ctx). In-flight UDP queries may go
// unanswered and TCP connections (including AXFR) may be cut, as permitted.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		s.logger.Info("dfw server shutting down")
		close(s.stopPeriodic)
		s.mu.Lock()
		s.closeAllLocked()
		s.mu.Unlock()
	})

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	var err error
	select {
	case <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	s.flushQueryLog()
	s.shutdownDone()
	return err
}

func (s *Server) shutdownDone() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.doneCh:
	default:
		close(s.doneCh)
	}
}

// Done returns a channel closed when the server has fully shut down. It lets a
// program that relies on the framework's own signal handling block until the
// server stops:
//
//	srv.Start()
//	<-srv.Done()
func (s *Server) Done() <-chan struct{} { return s.doneCh }

func (s *Server) closeAllLocked() {
	for _, c := range s.closers {
		_ = c.Close()
	}
	s.closers = nil
}

func (s *Server) addCloser(c io.Closer) {
	s.closers = append(s.closers, c)
}

// Addrs returns the addresses the server is actually listening on, which is
// useful when a configured port was 0 (an ephemeral port). It is valid after
// Start returns.
func (s *Server) Addrs() []ListenConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ListenConfig(nil), s.bound...)
}

func (s *Server) recordBound(t Transport, ap netip.AddrPort) {
	s.bound = append(s.bound, ListenConfig{Transport: t, AddrPort: ap})
}

func (s *Server) flushQueryLog() {
	if s.cfg.QueryLog == nil || s.cfg.QueryLog.Writer == nil {
		return
	}
	type flusher interface{ Flush() error }
	type syncer interface{ Sync() error }
	if f, ok := s.cfg.QueryLog.Writer.(flusher); ok {
		_ = f.Flush()
	}
	if sy, ok := s.cfg.QueryLog.Writer.(syncer); ok {
		_ = sy.Sync()
	}
}

func (s *Server) installSignalHandler() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig, ok := <-ch
		if !ok {
			return
		}
		s.logger.Info("received signal", slog.String("signal", sig.String()))
		_ = s.Shutdown(context.Background())
	}()
}

func (s *Server) startPeriodicLogging() {
	interval := s.cfg.Metrics.LogInterval
	if interval == 0 {
		interval = DefaultStatsLogInterval
	}
	if interval < 0 {
		return
	}
	s.wg.Go(func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-s.stopPeriodic:
				return
			case <-t.C:
				s.logStats()
				if s.cfg.Metrics.ResetPeakOnLog {
					s.stats.resetPeak()
				}
			}
		}
	})
}

func (s *Server) logStats() {
	s.logger.Info("statistics",
		slog.Uint64("queries", s.stats.totalQueries()),
		slog.Int64("tcp_connections", s.stats.tcpConns.Load()),
		slog.Int64("tcp_connections_peak", s.stats.tcpPeak.Load()),
		slog.Uint64("zone_transfers", s.stats.zoneTransfers.Load()),
		slog.Uint64("edns_queries", s.stats.ednsQueries.Load()),
		slog.Uint64("tsig_queries", s.stats.tsigQueries.Load()),
		slog.Uint64("do_queries", s.stats.doQueries.Load()),
		slog.Uint64("dnssec_signs", s.stats.dnssecSigns.Load()),
		slog.Uint64("query_bytes", s.stats.querySize.Load()),
		slog.Uint64("reply_bytes", s.stats.replySize.Load()),
	)
}

// dispatch parses one raw query and drives the response, applying the
// framework's default behaviours around the handler.
func (s *Server) dispatch(rw *responseWriter, raw []byte) {
	cfg := s.cfg

	msg, err := dnsmsg.ParseWireFormat(raw)
	if err != nil {
		if len(raw) >= 12 && !cfg.DefaultResponses.DisableFormErr {
			_ = rw.sendFramed(headerErrorResponse(raw, dnsmsg.RCodeFormatError))
			rw.written = true
		}
		return
	}

	qtype := "UNKNOWN"
	if len(msg.QuestionSection) > 0 {
		qtype = qtypeName(msg.QuestionSection[0].Type)
	}
	edns := parseEDNS(&msg)
	var tr *TSIGResult
	if cfg.TSIGKeys != nil {
		tr = cfg.TSIGKeys.verifyRequest(&msg, raw)
	}
	req := &Request{
		Message:    &msg,
		Raw:        raw,
		Transport:  rw.transport,
		LocalAddr:  rw.local,
		RemoteAddr: rw.remote,
		TSIG:       tr,
		EDNS:       edns,
	}
	rw.req = req
	s.stats.addQuery(rw.transport, qtype, len(raw), edns != nil, tr != nil, edns != nil && edns.DO)
	s.qlog.logQuery(raw, &msg)

	// Unsupported EDNS version -> BADVERS.
	if edns != nil && edns.Version != dnsmsg.EDNS0Version && !cfg.DefaultResponses.DisableBadVers {
		if resp, berr := badVersResponse(&msg, cfg.DefaultEDNSUDPSize); berr == nil {
			_ = rw.Reply(resp)
		}
		return
	}

	// TSIG present but failed verification -> NOTAUTH with a TSIG error.
	if tr != nil && !tr.Verified {
		if resp, nerr := notAuthTSIGResponse(&msg, tr); nerr == nil {
			_ = rw.Reply(resp, WithoutTSIG())
		}
		return
	}

	// Unsupported OPCODE -> NOTIMP.
	if msg.OPCODE != dnsmsg.OpcodeQuery && !cfg.DefaultResponses.DisableNotImp {
		_ = rw.Reply(errorResponseMessage(&msg, dnsmsg.RCodeNotImplemented, true))
		return
	}

	// AXFR access control.
	if len(msg.QuestionSection) > 0 && msg.QuestionSection[0].Type == typeAXFR {
		s.stats.addZoneTransfer()
		if !cfg.AXFR.allows(rw.remote.Addr(), tr) {
			_ = rw.Reply(errorResponseMessage(&msg, dnsmsg.RCodeRefused, true))
			return
		}
	}

	herr := s.safeServe(rw, req)
	if rw.written || rw.dropped {
		if herr != nil {
			s.logger.Warn("handler returned an error after responding", slog.Any("error", herr))
		}
		return
	}
	// The handler took no action. Treat an error (or a silent no-op) as a
	// server failure unless the default is disabled.
	if !cfg.DefaultResponses.DisableServFail {
		_ = rw.Reply(errorResponseMessage(&msg, dnsmsg.RCodeServerFailure, true))
	}
	if herr != nil {
		s.logger.Warn("handler error", slog.Any("error", herr))
	}
}

// safeServe calls the handler, converting a panic into an error so one query
// cannot crash the server.
func (s *Server) safeServe(rw *responseWriter, req *Request) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dfw: handler panic: %v", r)
		}
	}()
	return s.handler.ServeDNS(rw, req)
}
