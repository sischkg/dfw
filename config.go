package dfw

import (
	"log/slog"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Default configuration values (see docs/api-design.md).
const (
	// DefaultMaxTCPConns is the default TCP concurrent-connection limit.
	DefaultMaxTCPConns = 20
	// DefaultTCPIdleTimeout is the default TCP idle timeout.
	DefaultTCPIdleTimeout = time.Second
	// DefaultEDNSUDPSize is the default maximum UDP response size when the
	// query advertises none.
	DefaultEDNSUDPSize uint16 = 1232
	// DefaultMetricsNamespace is the default Prometheus metric name prefix.
	DefaultMetricsNamespace = "dfw"
	// DefaultStatsLogInterval is the default interval for logging statistics.
	DefaultStatsLogInterval = time.Minute
)

// Config configures a Server. The zero value is usable: a server with no
// listeners configured listens on the default addresses (UDP and TCP on
// 0.0.0.0:53 and [::]:53), rejects all AXFR, and logs to stderr at Info level.
//
// All parameters are set in the program; configuration files are out of scope.
type Config struct {
	// Listeners are the addresses and transports to serve. When empty the
	// server uses DefaultListeners().
	Listeners []ListenConfig

	// UDP tunes the UDP socket strategy. See UDPConfig.
	UDP UDPConfig

	// MaxTCPConns is the TCP concurrent-connection limit. Zero means
	// DefaultMaxTCPConns.
	MaxTCPConns int

	// TCPIdleTimeout bounds how long a TCP connection may be idle waiting to
	// read a query or write a reply. Zero means DefaultTCPIdleTimeout.
	TCPIdleTimeout time.Duration

	// DefaultEDNSUDPSize is the maximum UDP response size used when a query
	// carries no EDNS(0) OPT record. Zero means DefaultEDNSUDPSize.
	DefaultEDNSUDPSize uint16

	// TSIGKeys is the set of TSIG keys the server knows. Nil means TSIG is not
	// used.
	TSIGKeys *TSIGKeyStore

	// DNSSECKeys is the set of DNSSEC keys available for signing helpers. Nil
	// means no keys are loaded.
	DNSSECKeys *DNSSECKeyStore

	// AXFR controls which clients may transfer zones. The zero value denies
	// every AXFR request (default-deny).
	AXFR AXFRPolicy

	// DefaultResponses lets the application override or disable the
	// framework's default error responses.
	DefaultResponses DefaultResponseConfig

	// Log configures the framework's logging. The zero value logs to stderr at
	// Info level in text format.
	Log LogConfig

	// Metrics configures statistics and Prometheus exposition. The zero value
	// keeps counters in memory and logs them periodically but exposes no HTTP
	// endpoint.
	Metrics MetricsConfig

	// QueryLog, when non-nil, configures query/reply logging.
	QueryLog *QueryLogConfig

	// HandleSignals, when true (the default), makes the server install
	// SIGTERM/SIGINT handlers that trigger a graceful shutdown. Set DisableSignals
	// to opt out and drive Shutdown yourself.
	DisableSignals bool
}

// ListenConfig is one address/port/transport to serve.
type ListenConfig struct {
	Transport Transport
	AddrPort  netip.AddrPort
}

// UDPConfig tunes the UDP socket strategy (docs/api-design.md §13).
type UDPConfig struct {
	// DisableReusePort forces a single UDP socket per address instead of
	// SO_REUSEPORT. When false (the default) the server uses SO_REUSEPORT
	// where the platform supports it and falls back to a single socket where
	// it does not.
	DisableReusePort bool

	// Sockets is the number of SO_REUSEPORT sockets per address. Zero means
	// runtime.GOMAXPROCS(0). Ignored when SO_REUSEPORT is not used.
	Sockets int
}

// LogOutput selects the destination of the framework log.
type LogOutput int

const (
	// LogStderr logs to standard error (the default).
	LogStderr LogOutput = iota
	// LogStdout logs to standard output.
	LogStdout
	// LogSyslog logs to the system log.
	LogSyslog
)

// LogFormat selects the framework log encoding.
type LogFormat int

const (
	// LogText is slog's text handler (the default).
	LogText LogFormat = iota
	// LogJSON is slog's JSON handler.
	LogJSON
)

// LogConfig configures the framework log. The log uses log/slog.
type LogConfig struct {
	Output LogOutput
	Level  slog.Level
	Format LogFormat

	// SyslogTag is the syslog tag (program name) used when Output is
	// LogSyslog. Empty means "dfw".
	SyslogTag string

	// SyslogFacility is the syslog facility used when Output is LogSyslog.
	// Zero means the daemon facility (LOG_DAEMON).
	SyslogFacility SyslogFacility
}

// MetricsConfig configures statistics and Prometheus exposition
// (docs/api-design.md §11).
type MetricsConfig struct {
	// Listeners are the addresses to serve the Prometheus endpoint on. Nil
	// means 127.0.0.1:9153 and [::1]:9153. An empty (non-nil) slice disables
	// the HTTP endpoint while still keeping counters.
	Listeners []netip.AddrPort

	// Path is the HTTP path for metrics. Empty means "/metrics".
	Path string

	// AllowFrom restricts which client addresses may scrape metrics. Nil means
	// loopback only (127.0.0.1/32 and ::1/128).
	AllowFrom []netip.Prefix

	// Namespace is the metric name prefix. Empty means DefaultMetricsNamespace.
	// It applies only to the framework's own metrics; custom Collectors choose
	// their own names.
	Namespace string

	// Collectors are additional Prometheus collectors the application supplies,
	// registered alongside the framework's own metrics and served on the same
	// endpoint. Use this to export application-specific statistics such as a
	// per-zone query count: create a prometheus.CounterVec (or any other
	// collector), list it here, keep a reference, and update it from your
	// handler. Each collector must use metric names distinct from the
	// framework's and from each other, or Start reports a registration error.
	// Pick your own Namespace in the collector's Opts; do not reuse the
	// framework Namespace above. See examples/custom-metrics.
	Collectors []prometheus.Collector

	// LogInterval is how often statistics are logged. Zero means
	// DefaultStatsLogInterval. Negative disables periodic logging.
	LogInterval time.Duration

	// ResetPeakOnLog resets the TCP peak-connection gauge each time statistics
	// are logged. Default false.
	ResetPeakOnLog bool
}

// DefaultResponseConfig overrides the framework's default error responses.
// Each field, when set, replaces the framework's choice; disabling a default
// means the framework sends nothing for that condition.
type DefaultResponseConfig struct {
	// DisableFormErr, when true, makes the framework not answer unparseable
	// queries with FORMERR.
	DisableFormErr bool
	// DisableNotImp, when true, makes the framework not answer unsupported
	// OPCODEs with NOTIMP.
	DisableNotImp bool
	// DisableServFail, when true, makes the framework not answer a handler
	// error with SERVFAIL.
	DisableServFail bool
	// DisableBadVers, when true, makes the framework not answer an unsupported
	// EDNS version with BADVERS.
	DisableBadVers bool
}

// DefaultListeners returns the default listener set: UDP and TCP on
// 0.0.0.0:53 and [::]:53.
func DefaultListeners() []ListenConfig {
	v4 := netip.AddrPortFrom(netip.IPv4Unspecified(), 53)
	v6 := netip.AddrPortFrom(netip.IPv6Unspecified(), 53)
	return []ListenConfig{
		{Transport: UDP, AddrPort: v4},
		{Transport: TCP, AddrPort: v4},
		{Transport: UDP, AddrPort: v6},
		{Transport: TCP, AddrPort: v6},
	}
}

// withDefaults returns a copy of cfg with zero-valued fields replaced by their
// defaults.
func (cfg Config) withDefaults() Config {
	c := cfg
	if len(c.Listeners) == 0 {
		c.Listeners = DefaultListeners()
	}
	if c.MaxTCPConns == 0 {
		c.MaxTCPConns = DefaultMaxTCPConns
	}
	if c.TCPIdleTimeout == 0 {
		c.TCPIdleTimeout = DefaultTCPIdleTimeout
	}
	if c.DefaultEDNSUDPSize == 0 {
		c.DefaultEDNSUDPSize = DefaultEDNSUDPSize
	}
	return c
}
