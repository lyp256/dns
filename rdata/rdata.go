package rdata

import "net"

// A RR. See RFC 1035.
type A struct {
	net.IP `dns:"a"`
}

// AAAA RR. See RFC 3596.
type AAAA struct {
	net.IP `dns:"aaaa"`
}

// MX RR. See RFC 1035.
type MX struct {
	Preference uint16
	Mx         string `dns:"cdomain-name"`
}

// TXT RR. See RFC 1035.
type TXT struct {
	Txt []string `dns:"txt"`
}
