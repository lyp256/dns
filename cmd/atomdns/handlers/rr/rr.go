package rr

import (
	"bufio"
	"bytes"
	"net"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type Rr struct {
	Active []string
}

// rr returns the rrs from buf, according to typ, if typ doesn't match any parsed RRs, nil is returned.
func rr(buf *bytes.Buffer, typ uint16) []dns.RR {
	var rrs []dns.RR
	switch typ {
	case dns.TypeA:
		ips := parseA(buf)
		rrs = make([]dns.RR, len(ips))
		for i := range ips {
			rrs[i] = &dns.A{A: ips[i]}
		}
	case dns.TypeAAAA:
		ips := parseAAAA(buf)
		rrs = make([]dns.RR, len(ips))
		for i := range ips {
			rrs[i] = &dns.AAAA{AAAA: ips[i]}
		}
	case dns.TypeCNAME:
		domains := parseCNAME(buf)
		rrs = make([]dns.RR, len(domains))
		for i := range domains {
			rrs[i] = &dns.CNAME{Target: dnsutil.Fqdn(domains[i])}
		}
	case dns.TypeTXT:
		txts := parseTXT(buf)
		rrs = make([]dns.RR, len(txts))
		for i := range txts {
			rrs[i] = &dns.TXT{Txt: txts[i]}
		}
	}
	return rrs
}

// Various parse functions that parse the output of the executed template and return the data.

func parseA(buf *bytes.Buffer) []net.IP {
	ips := []net.IP{}
	scanner := bufio.NewScanner(buf)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		ip := net.ParseIP(string(line))
		if ip == nil || ip.To4() == nil {
			continue
		}
		ips = append(ips, ip)
	}
	return ips
}

func parseAAAA(buf *bytes.Buffer) []net.IP {
	ips := []net.IP{}
	scanner := bufio.NewScanner(buf)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		ip := net.ParseIP(string(line))
		if ip == nil || ip.To16() == nil {
			continue
		}
		ips = append(ips, ip)
	}
	return ips
}

func parseCNAME(buf *bytes.Buffer) []string {
	domains := []string{}
	scanner := bufio.NewScanner(buf)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		domain := string(line)
		if !dnsutil.IsName(domain) {
			continue
		}
		domains = append(domains, domain)
	}
	return domains
}

func parseTXT(buf *bytes.Buffer) [][]string {
	return nil
}
