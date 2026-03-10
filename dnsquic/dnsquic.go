// Package dnsquic implements DNS over QUIC as described in RFC 9250.
package dnsquic

import "codeberg.org/miekg/dns/dnshttp"

// NextProtos is the configuration a tls.Config must carry to be compatible with most clients.
var NextProtos = []string{"doq"}

// Error codes as specified in RFC 9250.
const (
	ErrorNone             = 0x0
	ErrorInternal         = 0x1
	ErrorProtocol         = 0x2
	ErrorRequestCancelled = 0x3
	ErrorExcessiveLoad    = 0x4
	ErrorUnspecified      = 0x5
	ErrorReserved         = 0xd098ea5e
)

// MsgAccepFunc is the function that checks if the incoming message is valid. This function can be a noop, but
// should never be nil.
var MsgAcceptFunc = dnshttp.DefaultMsgAcceptFunc
