package rr

import (
	"bufio"
	"bytes"
	"net"

	"codeberg.org/miekg/dns/dnsutil"
)

type Rr struct {
	Active []string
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
