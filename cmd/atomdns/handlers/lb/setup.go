package lb

import (
	"fmt"

	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnsserver"
)

func (l *Lb) Setup(co *dnsserver.Controller) error {
	for co.Next() {
		args := co.RemainingArgs()
		if len(args) == 0 {
			return nil
		}
		if len(args) > 1 {
			return co.ArgErr()
		}
		if len(args) == 1 && args[0] != "round_robin" {
			return co.PropErr(fmt.Errorf("expected %s, got %s", "round_robin", args[0]))
		}

	}
	return nil
}
