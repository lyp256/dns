package rr

import (
	"bufio"
	"bytes"
	"net"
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
		if ip.To4() == nil {
			continue
		}
		ips = append(ips, ip)
	}
	return ips
}

func parseAAAA(buf *bytes.Buffer) []net.IP {
	return nil
}

func parseCNAME(buf *bytes.Buffer) []string {
	return nil
}

func parseTXT(buf *bytes.Buffer) [][]string {
	return nil
}
