package rr

import (
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/internal/conffile"
)

func (r *Rr) Setup(d *conffile.Dispenser) error {
	// called from global, when it sees `rr`.
	for d.NextBlock(0) {
		switch d.Val() {
		case "GOTMPL":
			dns.TypeToRR[codepoint] = func() dns.RR { return new(GOTMPL) }
			dns.TypeToString[codepoint] = "GOTMPL"
			dns.StringToType["GOTMPL"] = codepoint
			r.Active = []string{"GOTMPL"}
		default:
			return d.PropErr()
		}
	}
	return nil
}
