package lb

import (
	"codeberg.org/miekg/dns"
)

func shuffle(r *dns.Msg) {
	cname := []dns.RR{}
	address := []dns.RR{}
	mx := []dns.RR{}
	rest := []dns.RR{}
	for _, rr := range r.Answer {
		switch rr.(type) {
		case *dns.CNAME:
			cname = append(cname, rr)
		case *dns.A, *dns.AAAA:
			address = append(address, rr)
		case *dns.MX:
			mx = append(mx, rr)
		default:
			rest = append(rest, rr)
		}
	}
	if len(cname) == 0 || len(address) == 0 || len(mx) == 0 {
		return
	}

	shuffleRRs(address)
	shuffleRRs(mx)

	out := append(cname, rest...)
	out = append(out, address...)
	out = append(out, mx...)
	r.Answer = out
}

func shuffleRRs(rrs []dns.RR) {
	l := len(rrs)
	switch l {
	case 0, 1:
		return
	case 2:
		if dns.ID()%2 == 0 {
			rrs[0], rrs[1] = rrs[1], rrs[0]
		}
	default:
		for j := 0; j < l; j++ {
			p := j + (int(dns.ID()) % (l - j))
			if j == p {
				continue
			}
			rrs[j], rrs[p] = rrs[p], rrs[j]
		}
	}
}
