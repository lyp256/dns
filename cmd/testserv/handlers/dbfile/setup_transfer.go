package dbfile

import (
	"fmt"
	"net"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/testserv/internal/dnsserver"
	"codeberg.org/miekg/dns/dnsutil"
)

// SetupTransfer handles the transfer options.
func (d *Dbfile) SetupTransfer(co dnsserver.Controller) error {
	d.To, d.From = &Transfer{}, &Transfer{}

	for co.NextBlock() {
		println("C", co.Val())
		switch co.Val() {
		case "from":
			println("FROM")
			args := co.RemainingArgs()
			if len(args) == 0 {
				return co.ArgErr()
			}
			fmt.Printf("%v\n", args)
			for _, arg := range args {
				if ip := net.ParseIP(arg); ip == nil {
					return co.PropErr(fmt.Errorf("failed to parse IP: %q", arg))
				}
			}
			if co.NextBlock() {
				println("NEXT BLOCKX")
				switch co.Val() {
				case "key":
					if err := d.To.SetupTransferTSIG(co); err != nil {
						return err
					}

				default:
					return co.PropErr()
				}
			}

		case "to":
			println("TO")
			args := co.RemainingArgs()

			fmt.Printf("%v\n", args)
			for _, arg := range args {
				if ip := net.ParseIP(arg); ip == nil {
					return co.PropErr(fmt.Errorf("failed to parse IP: %q", arg))
				}
			}
			println("COC", co.Val())
			if co.NextBlock() {
				switch co.Val() {
				case "key":
					if err := d.From.SetupTransferTSIG(co); err != nil {
						return err
					}
				case "notify":
					args := co.RemainingArgs()
					for _, arg := range args {
						if ip := net.ParseIP(arg); ip == nil {
							return co.PropErr(fmt.Errorf("failed to parse IP %q", arg))
						}
					}
					d.To.Notifies = args
					println("DDS", co.Val())
					if co.NextBlock() {
						co.Next()
						println("NEXTLBOXK")
						if co.Val() != "source" {
							println("DSOP")
							return co.PropErr()
						}
						args = co.RemainingArgs()
						if len(args) == 0 {
							return co.ArgErr()
						}
						for _, arg := range args {
							if ip := net.ParseIP(arg); ip == nil {
								return co.PropErr(fmt.Errorf("failed to parse IP %q", arg))
							}
						}
						d.To.Sources = args
					}
					println("next block false")

				default:
					println("FDFD")
					return co.PropErr()
				}
				println("out of to block")
			}

		default:
			println("ERR")
			return co.PropErr(fmt.Errorf("expected 'to' or 'from', got: %q", co.Val()))
		}
	}
	println("DONE?", co.Val())
	return nil
}

// SetuptransferTSIG handles the transfer tsig option.
func (t *Transfer) SetupTransferTSIG(co dnsserver.Controller) error {
	// we're called after key ....
	args := co.RemainingArgs()
	if len(args) != 3 {
		return co.ArgErr()
	}
	if !dnsutil.IsName(args[0]) {
		return co.PropErr(fmt.Errorf("name %q is not a domain name", args[0]))
	}
	if !dnsutil.IsName(args[1]) {
		return co.PropErr(fmt.Errorf("algorithm %s is not a domain name", args[0]))
	}
	t.TSIG = dns.NewTSIG(args[0], args[1], 0)
	t.TSIGSecret = args[2]
	return nil
}
