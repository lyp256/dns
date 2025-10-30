package localroot

import (
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile"
	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnsserver"
)

// IP addresses from localroot.
var LocalrootFrom = []string{
	"128.9.28.5",                  // localroot-w-4
	"2001:1878:401::8009:1c05",    // localroot-w-6
	"128.9.63.145",                // localroot-e-4
	"2001:470:7:b8:1:0:8009:3f91", // localroot-e-6
	"206.117.5.93",                // localroot-lax-4
	"2001:500:204::1:0:93",        // localroot-lax-6
}

func (l *Localroot) Setup(co *dnsserver.Controller) (err error) {
	l.From = &dbfile.Transfer{}
	for co.NextBlock(0) {
		switch co.Val() {
		case "key":
			if err := l.From.SetupTransferTSIG(co); err != nil {
				return err
			}
		default:
			return co.SyntaxErr("expected 'from', got: " + co.Val())
		}
	}
	if l.From.TSIGSecret == "" {
		return co.Err("TSIG configuration is required")
	}
	l.From.IPs = LocalrootFrom
	return nil
}
