package dnsutil

import "codeberg.org/miekg/dns"

// Truncate ensures m is no larger than size by removing RRs from the end of the
// additional, authority and answer sections, in that order. When a section is
// sorted with [dns.RRset], truncation happens on RRset boundaries. RRSIG records
// are also removed with the RRset they cover, and removing an RRSIG removes its
// covered RRset when that RRset is present in the same section.
//
// Per RFC 2181 section 9, additional data may be omitted when a response must be
// truncated. This helper removes all additional records before authority and
// answer records; it does not determine whether additional records are required
// glue for a delegation response.
//
// The TC bit is set when any RR is removed. If the fixed parts of the message,
// such as the header, question and pseudo section, are larger than size, the
// message is left as small as possible. If m advertises an EDNS0 UDP payload
// size larger than size, the advertised size is clamped to size.
func Truncate(m *dns.Msg, size int) {
	if m == nil {
		return
	}

	dirty, truncated := false, false
	defer func() {
		if !dirty {
			return
		}
		if truncated {
			m.Truncated = true
		}
		if m.Data != nil {
			m.Data = m.Data[:0]
		}
	}()

	if size > 0 && int(m.UDPSize) > size {
		m.UDPSize = uint16(size)
		dirty = true
	}

	l := m.Len()
	if l <= size {
		return
	}

	for l > size {
		var removed int
		switch {
		case len(m.Extra) > 0:
			m.Extra, removed = truncateSection(m.Extra)
		case len(m.Ns) > 0:
			m.Ns, removed = truncateSection(m.Ns)
		case len(m.Answer) > 0:
			m.Answer, removed = truncateSection(m.Answer)
		default:
			truncated = true
			return
		}
		if removed == 0 {
			return
		}
		l -= removed
		dirty = true
		truncated = true
	}
}

func truncateSection(rrs []dns.RR) ([]dns.RR, int) {
	remove := make([]bool, len(rrs))

	start := rrsetStart(rrs, len(rrs))
	mark(remove, start, len(rrs))

	for i := start; i < len(rrs); i++ {
		if sig, ok := rrs[i].(*dns.RRSIG); ok {
			markCoveredRRset(rrs, remove, sig)
			continue
		}
		markCoveringRRSIGs(rrs, remove, rrs[i])
	}

	return removeRRs(rrs, remove)
}

func rrsetStart(rrs []dns.RR, end int) int {
	for start := end - 1; start > 0; start-- {
		if !IsRRset(rrs[start-1 : end]) {
			return start
		}
	}
	return 0
}

func markCoveredRRset(rrs []dns.RR, remove []bool, sig *dns.RRSIG) {
	for i, rr := range rrs {
		if remove[i] || dns.RRToType(rr) != sig.TypeCovered {
			continue
		}
		if rr.Header().Class != sig.Header().Class || !dns.EqualName(rr.Header().Name, sig.Header().Name) {
			continue
		}
		start := rrsetStart(rrs, i+1)
		end := rrsetEnd(rrs, i)
		mark(remove, start, end)
	}
}

func markCoveringRRSIGs(rrs []dns.RR, remove []bool, covered dns.RR) {
	for i, rr := range rrs {
		if remove[i] {
			continue
		}
		sig, ok := rr.(*dns.RRSIG)
		if !ok || sig.TypeCovered != dns.RRToType(covered) {
			continue
		}
		if sig.Header().Class != covered.Header().Class || !dns.EqualName(sig.Header().Name, covered.Header().Name) {
			continue
		}
		start := rrsigStart(rrs, i)
		end := rrsigEnd(rrs, i)
		mark(remove, start, end)
	}
}

func rrsetEnd(rrs []dns.RR, start int) int {
	for end := start + 1; end < len(rrs); end++ {
		if !IsRRset(rrs[start : end+1]) {
			return end
		}
	}
	return len(rrs)
}

func rrsigStart(rrs []dns.RR, i int) int {
	sig := rrs[i].(*dns.RRSIG)
	for i > 0 && sameRRSIGTypeCovered(rrs[i-1], sig) {
		i--
	}
	return i
}

func rrsigEnd(rrs []dns.RR, i int) int {
	sig := rrs[i].(*dns.RRSIG)
	for i++; i < len(rrs) && sameRRSIGTypeCovered(rrs[i], sig); i++ {
	}
	return i
}

func sameRRSIGTypeCovered(rr dns.RR, sig *dns.RRSIG) bool {
	other, ok := rr.(*dns.RRSIG)
	if !ok {
		return false
	}
	return other.TypeCovered == sig.TypeCovered &&
		other.Header().Class == sig.Header().Class &&
		dns.EqualName(other.Header().Name, sig.Header().Name)
}

func mark(remove []bool, start, end int) {
	for i := start; i < end; i++ {
		remove[i] = true
	}
}

func removeRRs(rrs []dns.RR, remove []bool) ([]dns.RR, int) {
	n, removed := 0, 0
	for i, rr := range rrs {
		if remove[i] {
			removed += rr.Len()
			continue
		}
		rrs[n] = rr
		n++
	}
	clear(rrs[n:])
	return rrs[:n], removed
}
