// Package dfw is a framework for building authoritative DNS servers.
//
// DFW receives and parses DNS queries over UDP and TCP and lets the
// application supply the response. The application registers a Handler and
// writes replies through a ResponseWriter; the framework handles the network
// layer, EDNS(0) sizing and truncation, TSIG, DNSSEC signing helpers, AXFR,
// NOTIFY, logging, statistics and graceful shutdown.
//
// DNS message parsing, assembly, serialization, EDNS(0), TSIG and DNSSEC are
// provided by github.com/sischkg/dnsmsg. DFW implements the UDP/TCP transport
// itself and does not use dnsmsg's client-side send functions.
//
// Intended uses include DNS-based load balancing and exercising the behaviour
// of full resolvers against authoritative servers, including deliberately
// malformed or abnormal responses through a set of low-level interfaces.
//
// The design is documented in docs/api-design.md.
package dfw

// Version is the DFW framework version.
const Version = "0.0.0-dev"
