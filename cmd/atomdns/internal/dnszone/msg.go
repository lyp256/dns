package dnszone

import (
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Hints give a hint to the functions here on what type of answer we got. This could be (mostly?) be done in
// retrieve, but requires redoing work already done, easier to just notify what we have.
type Hint int

const (
	hintAnswer Hint = iota
	hintDelegationNS
	hintDelegationDELEG
	hintWildcard
)

// Synthesize handles all wildcard responses, we are only called when we hit a wildcard and didn't find any
// more specific. I.e. original qname did not exist. Now we need to assemble the answer plus adding the NSECs
// that validate the answer. If sosynthesis.Name != encloser.Name, those two NSECs need to be added.
func Synthesize(z Interface, r *dns.Msg, sosynthesis, encloser *Node, re *Restart) *dns.Msg {
	// Synthesis, can still lead to no data if the qtype doesn't match.
	switch len(sosynthesis.RRs) {
	case 0:
		// NODATA response, when there are no RRs or when we fall through from above.
		Ns(z, r)
		NsWildcard(z, r)
	default:
		qtype := dns.RRToType(r.Question[0])
		for _, rr := range sosynthesis.RRs {
			if dns.RRToType(rr) == qtype {
				rr1 := rr.Clone()
				rr1.Header().Name = r.Question[0].Header().Name // replace owner names with the qname
				r.Answer = append(r.Answer, rr1)
			}
			if r.Security {
				if _, ok := rr.(*dns.NSEC); ok {
					r.Ns = append(r.Ns, rr) // SoS' NSEC
				}
				if s, ok := rr.(*dns.RRSIG); ok {
					if s.TypeCovered == qtype {
						rr1 := rr.Clone()
						rr1.Header().Name = r.Question[0].Header().Name
						r.Answer = append(r.Answer, rr1)
					}
					if s.TypeCovered == dns.TypeNSEC {
						r.Ns = append(r.Ns, rr)
					}
				}
			}
		}

		if len(r.Answer) > 0 {
			return r
		}

		// NODATA: as the type isn't there, only need SOA + RRSIG.
		NsNoData(z, r)
	}

	return r
}

func Found(z Interface, r *dns.Msg, encloser *Node, hint Hint, re *Restart) *dns.Msg {
	section := &r.Answer
	qtype := dns.RRToType(r.Question[0])
	if hint == hintDelegationNS {
		r.Authoritative = false
		section = &r.Ns
		qtype = dns.TypeNS
	}
	if hint == hintDelegationDELEG {
		r.Authoritative = false
		section = &r.Ns
		qtype = dns.TypeDELEG
	}

	// NXDOOMAIN response.
	if hint != hintDelegationNS && hint != hintDelegationDELEG && !dns.EqualName(encloser.Name, r.Question[0].Header().Name) {
		Ns(z, r)
		NsWildcard(z, r)
		if re != nil {
			r.Question[0].Header().Name = re.Name
		}
		r.Rcode = dns.RcodeNameError
		return r
	}

	// If this is a CNAME we need to chase it within the zone for (up to 8?) CNAME chains.
	if qtype != dns.TypeCNAME && IsCNAME(encloser.RRs) {
		return Canonical(z, r, encloser, re)
	}
	if re != nil {
		// First answer in the chain must have the original qname.
		// But this is only true if we have a full chain. Use the saved re.Name.
		r.Question[0].Header().Name = re.Name
		r.Answer = append(r.Answer, re.Answer...)
	}

	for _, rr := range encloser.RRs {
		if dns.RRToType(rr) == qtype {
			// Also adds DELEG rrs.
			*section = append(*section, rr)
		}
		if hint == hintDelegationNS {
			if n, ok := rr.(*dns.NS); ok {
				// if the owner name is a child of the target we need to find the glue
				if dnsutil.IsBelow(rr.Header().Name, n.Ns) {
					ExtraGlue(z, r, n.Ns)
				}
			}
		}
	}

	ds := SectionDS(section, r, encloser.RRs, hint)
	if !ds {
		SectionProof(section, r, encloser.RRs, hint)
	}
	SectionRRSIG(section, r, encloser.RRs, hint, qtype)
	if len(*section) > 0 {
		return r
	}

	// NODATA response.
	Ns(z, r)
	return r
}

// Canonical follows the cname chain.
func Canonical(z Interface, r *dns.Msg, encloser *Node, re *Restart) *dns.Msg {
	if re == nil {
		re = &Restart{Name: r.Question[0].Header().Name}
	}

	for _, rr := range encloser.RRs {
		switch rr := rr.(type) {
		case *dns.CNAME:
			r.Question[0].Header().Name = rr.Target
			re.Answer = append(re.Answer, rr)
		case *dns.RRSIG:
			if r.Security && rr.TypeCovered == dns.TypeCNAME {
				re.Answer = append(re.Answer, rr)
			}
		}
	}
	re.I++
	if re.I > 7 {
		r.Question[0].Header().Name = re.Name
		return r
	}
	return Retrieve(z, r, re)
}

func Ns(z Interface, r *dns.Msg) {
	for _, rr := range z.Apex().RRs {
		switch rr := rr.(type) {
		case *dns.SOA:
			r.Ns = append(r.Ns, rr)
		case *dns.NSEC:
			if r.Security {
				r.Ns = append(r.Ns, rr)
			}
		case *dns.RRSIG:
			if r.Security && (rr.TypeCovered == dns.TypeSOA || rr.TypeCovered == dns.TypeNSEC) {
				r.Ns = append(r.Ns, rr)
			}
		}
	}
}

func NsWildcard(z Interface, r *dns.Msg) {
	if !r.Security {
		return
	}
	prev := z.Previous(r.Question[0].Header().Name)
	if !dns.EqualName(prev.Name, z.Origin()) {
		for _, rr := range prev.RRs {
			if _, ok := rr.(*dns.NSEC); ok {
				r.Ns = append(r.Ns, rr)
				continue
			}
			if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == dns.TypeNSEC {
				r.Ns = append(r.Ns, rr)
			}
		}
	}
}

func NsNoData(z Interface, r *dns.Msg) {
	for _, rr := range z.Apex().RRs {
		if _, ok := rr.(*dns.SOA); ok {
			r.Ns = append(r.Ns, rr)
			continue
		}
		if r.Security {
			if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == dns.TypeSOA {
				r.Ns = append(r.Ns, rr)
			}
		}
	}
}

func ExtraGlue(z Interface, r *dns.Msg, ns string) {
	glue, ok := z.Get(ns)
	if !ok {
		return
	}
	for _, rr := range glue.RRs {
		switch rr := rr.(type) {
		case *dns.A:
			r.Extra = append(r.Extra, rr)
		case *dns.AAAA:
			r.Extra = append(r.Extra, rr)
		}
	}
}

func SectionDS(section *[]dns.RR, r *dns.Msg, encloser []dns.RR, hint Hint) bool {
	if hint != hintDelegationNS && hint != hintDelegationDELEG {
		return false
	}
	if !r.Security {
		return false
	}
	ds := false
	for j := range encloser {
		if _, ok := encloser[j].(*dns.DS); ok {
			*section = append(*section, encloser[j])
			ds = true
		}
	}
	return ds
}

func SectionProof(section *[]dns.RR, r *dns.Msg, encloser []dns.RR, hint Hint) {
	if hint != hintDelegationNS && hint != hintDelegationDELEG {
		return
	}
	if !r.Security {
		return
	}
	for j := range encloser {
		if dns.RRToType(encloser[j]) == dns.TypeNSEC {
			*section = append(*section, encloser[j])
		}
		if s, ok := encloser[j].(*dns.RRSIG); ok && s.TypeCovered == dns.TypeNSEC {
			*section = append(*section, encloser[j])
		}
	}
}

func SectionRRSIG(section *[]dns.RR, r *dns.Msg, encloser []dns.RR, hint Hint, qtype uint16) {
	if !r.Security {
		return
	}
	for j := range encloser {
		if s, ok := encloser[j].(*dns.RRSIG); ok {
			if s.TypeCovered == qtype {
				*section = append(*section, encloser[j])
			}
			if hint == hintDelegationNS || hint == hintDelegationDELEG {
				if s.TypeCovered == dns.TypeDS {
					*section = append(*section, encloser[j])
				}
			}
		}
	}
}

func IsCNAME(encloser []dns.RR) bool {
	for j := range encloser {
		if _, ok := encloser[j].(*dns.CNAME); ok {
			return true
		}
	}
	return false
}
