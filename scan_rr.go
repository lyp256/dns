package dns

import (
	"strconv"
	"strings"

	"codeberg.org/miekg/dns/internal/ddd"
	"codeberg.org/miekg/dns/internal/dnslex"
)

func (rr *A) parse(c *dnslex.Lexer, o string) *ParseError    { return parseA(&rr.A, c, o) }
func (rr *AAAA) parse(c *dnslex.Lexer, o string) *ParseError { return parseAAAA(&rr.AAAA, c, o) }
func (rr *NS) parse(c *dnslex.Lexer, o string) *ParseError   { return parseNS(&rr.NS, c, o) }
func (rr *PTR) parse(c *dnslex.Lexer, o string) *ParseError  { return parsePTR(&rr.PTR, c, o) }
func (rr *NSAPPTR) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseNSAPPTR(&rr.NSAPPTR, c, o)
}
func (rr *RP) parse(c *dnslex.Lexer, o string) *ParseError     { return parseRP(&rr.RP, c, o) }
func (rr *MR) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMR(&rr.MR, c, o) }
func (rr *MB) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMB(&rr.MB, c, o) }
func (rr *MG) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMG(&rr.MG, c, o) }
func (rr *HINFO) parse(c *dnslex.Lexer, o string) *ParseError  { return parseHINFO(&rr.HINFO, c, o) }
func (rr *ISDN) parse(c *dnslex.Lexer, o string) *ParseError   { return parseISDN(&rr.ISDN, c, o) }
func (rr *MINFO) parse(c *dnslex.Lexer, o string) *ParseError  { return parseMINFO(&rr.MINFO, c, o) }
func (rr *MF) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMF(&rr.MF, c, o) }
func (rr *MD) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMD(&rr.MD, c, o) }
func (rr *MX) parse(c *dnslex.Lexer, o string) *ParseError     { return parseMX(&rr.MX, c, o) }
func (rr *RT) parse(c *dnslex.Lexer, o string) *ParseError     { return parseRT(&rr.RT, c, o) }
func (rr *AFSDB) parse(c *dnslex.Lexer, o string) *ParseError  { return parseAFSDB(&rr.AFSDB, c, o) }
func (rr *X25) parse(c *dnslex.Lexer, o string) *ParseError    { return parseX25(&rr.X25, c, o) }
func (rr *KX) parse(c *dnslex.Lexer, o string) *ParseError     { return parseKX(&rr.KX, c, o) }
func (rr *CNAME) parse(c *dnslex.Lexer, o string) *ParseError  { return parseCNAME(&rr.CNAME, c, o) }
func (rr *DNAME) parse(c *dnslex.Lexer, o string) *ParseError  { return parseDNAME(&rr.DNAME, c, o) }
func (rr *SOA) parse(c *dnslex.Lexer, o string) *ParseError    { return parseSOA(&rr.SOA, c, o) }
func (rr *SRV) parse(c *dnslex.Lexer, o string) *ParseError    { return parseSRV(&rr.SRV, c, o) }
func (rr *NAPTR) parse(c *dnslex.Lexer, o string) *ParseError  { return parseNAPTR(&rr.NAPTR, c, o) }
func (rr *TALINK) parse(c *dnslex.Lexer, o string) *ParseError { return parseTALINK(&rr.TALINK, c, o) }
func (rr *LOC) parse(c *dnslex.Lexer, o string) *ParseError    { return parseLOC(&rr.LOC, c, o) }
func (rr *CERT) parse(c *dnslex.Lexer, o string) *ParseError   { return parseCERT(&rr.CERT, c, o) }
func (rr *OPENPGPKEY) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseOPENPGPKEY(&rr.OPENPGPKEY, c, o)
}
func (rr *HIP) parse(c *dnslex.Lexer, o string) *ParseError    { return parseHIP(&rr.HIP, c, o) }
func (rr *CSYNC) parse(c *dnslex.Lexer, o string) *ParseError  { return parseCSYNC(&rr.CSYNC, c, o) }
func (rr *ZONEMD) parse(c *dnslex.Lexer, o string) *ParseError { return parseZONEMD(&rr.ZONEMD, c, o) }
func (rr *SIG) parse(c *dnslex.Lexer, o string) *ParseError    { return parseRRSIG(&rr.RRSIG.RRSIG, c, o) }
func (rr *RRSIG) parse(c *dnslex.Lexer, o string) *ParseError  { return parseRRSIG(&rr.RRSIG, c, o) }
func (rr *NXT) parse(c *dnslex.Lexer, o string) *ParseError    { return parseNSEC(&rr.NSEC.NSEC, c, o) }
func (rr *NSEC) parse(c *dnslex.Lexer, o string) *ParseError   { return parseNSEC(&rr.NSEC, c, o) }
func (rr *NSEC3) parse(c *dnslex.Lexer, o string) *ParseError  { return parseNSEC3(&rr.NSEC3, c, o) }
func (rr *NSEC3PARAM) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseNSEC3PARAM(&rr.NSEC3PARAM, c, o)
}
func (rr *EUI48) parse(c *dnslex.Lexer, o string) *ParseError  { return parseEUI48(&rr.EUI48, c, o) }
func (rr *EUI64) parse(c *dnslex.Lexer, o string) *ParseError  { return parseEUI64(&rr.EUI64, c, o) }
func (rr *SSHFP) parse(c *dnslex.Lexer, o string) *ParseError  { return parseSSHFP(&rr.SSHFP, c, o) }
func (rr *DNSKEY) parse(c *dnslex.Lexer, o string) *ParseError { return parseDNSKEY(&rr.DNSKEY, c, o) }
func (rr *KEY) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseDNSKEY(&rr.DNSKEY.DNSKEY, c, o)
}
func (rr *CDNSKEY) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseDNSKEY(&rr.DNSKEY.DNSKEY, c, o)
}
func (rr *DS) parse(c *dnslex.Lexer, o string) *ParseError     { return parseDS(&rr.DS, c, o) }
func (rr *DLV) parse(c *dnslex.Lexer, o string) *ParseError    { return parseDS(&rr.DS.DS, c, o) }
func (rr *CDS) parse(c *dnslex.Lexer, o string) *ParseError    { return parseDS(&rr.DS.DS, c, o) }
func (rr *RKEY) parse(c *dnslex.Lexer, o string) *ParseError   { return parseRKEY(&rr.RKEY, c, o) }
func (rr *EID) parse(c *dnslex.Lexer, o string) *ParseError    { return parseEID(&rr.EID, c, o) }
func (rr *NIMLOC) parse(c *dnslex.Lexer, o string) *ParseError { return parseNIMLOC(&rr.NIMLOC, c, o) }
func (rr *GPOS) parse(c *dnslex.Lexer, o string) *ParseError   { return parseGPOS(&rr.GPOS, c, o) }
func (rr *TA) parse(c *dnslex.Lexer, o string) *ParseError     { return parseTA(&rr.TA, c, o) }
func (rr *TLSA) parse(c *dnslex.Lexer, o string) *ParseError   { return parseTLSA(&rr.TLSA, c, o) }
func (rr *SMIMEA) parse(c *dnslex.Lexer, o string) *ParseError { return parseSMIMEA(&rr.SMIMEA, c, o) }
func (rr *RFC3597) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseRFC3597(&rr.RFC3597, c, o)
}
func (rr *SPF) parse(c *dnslex.Lexer, o string) *ParseError     { return parseTXT(&rr.TXT.TXT, c, o) }
func (rr *AVC) parse(c *dnslex.Lexer, o string) *ParseError     { return parseTXT(&rr.TXT.TXT, c, o) }
func (rr *TXT) parse(c *dnslex.Lexer, o string) *ParseError     { return parseTXT(&rr.TXT, c, o) }
func (rr *NINFO) parse(c *dnslex.Lexer, o string) *ParseError   { return parseNINFO(&rr.NINFO, c, o) }
func (rr *RESINFO) parse(c *dnslex.Lexer, o string) *ParseError { return parseTXT(&rr.TXT.TXT, c, o) }
func (rr *WALLET) parse(c *dnslex.Lexer, o string) *ParseError  { return parseTXT(&rr.TXT.TXT, c, o) }
func (rr *CLA) parse(c *dnslex.Lexer, o string) *ParseError     { return parseTXT(&rr.TXT.TXT, c, o) }
func (rr *IPN) parse(c *dnslex.Lexer, o string) *ParseError     { return parseIPN(&rr.IPN, c, o) }
func (rr *URI) parse(c *dnslex.Lexer, o string) *ParseError     { return parseURI(&rr.URI, c, o) }
func (rr *DHCID) parse(c *dnslex.Lexer, o string) *ParseError   { return parseDHCID(&rr.DHCID, c, o) }
func (rr *NID) parse(c *dnslex.Lexer, o string) *ParseError     { return parseNID(&rr.NID, c, o) }
func (rr *L32) parse(c *dnslex.Lexer, o string) *ParseError     { return parseL32(&rr.L32, c, o) }
func (rr *LP) parse(c *dnslex.Lexer, o string) *ParseError      { return parseLP(&rr.LP, c, o) }
func (rr *L64) parse(c *dnslex.Lexer, o string) *ParseError     { return parseL64(&rr.L64, c, o) }
func (rr *UID) parse(c *dnslex.Lexer, o string) *ParseError     { return parseUID(&rr.UID, c, o) }
func (rr *GID) parse(c *dnslex.Lexer, o string) *ParseError     { return parseGID(&rr.GID, c, o) }
func (rr *UINFO) parse(c *dnslex.Lexer, o string) *ParseError   { return parseUINFO(&rr.UINFO, c, o) }
func (rr *PX) parse(c *dnslex.Lexer, o string) *ParseError      { return parsePX(&rr.PX, c, o) }
func (rr *CAA) parse(c *dnslex.Lexer, o string) *ParseError     { return parseCAA(&rr.CAA, c, o) }
func (rr *TKEY) parse(c *dnslex.Lexer, o string) *ParseError    { return parseTKEY(&rr.TKEY, c, o) }
func (rr *SVCB) parse(c *dnslex.Lexer, o string) *ParseError    { return parseSVCB(&rr.SVCB, c, o) }
func (rr *HTTPS) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseSVCB(&rr.SVCB.SVCB, c, o)
}
func (rr *DELEG) parse(c *dnslex.Lexer, o string) *ParseError { return parseDELEG(&rr.DELEG, c, o) }
func (rr *DELEGI) parse(c *dnslex.Lexer, o string) *ParseError {
	return parseDELEG(&rr.DELEG.DELEG, c, o)
}
func (rr *DSYNC) parse(c *dnslex.Lexer, o string) *ParseError { return parseDSYNC(&rr.DSYNC, c, o) }

// escapedStringOffset finds the offset within a string (which may contain escape
// sequences) that corresponds to a certain byte offset. If the input offset is
// out of bounds, -1 is returned (which is *not* considered an error).
func escapedStringOffset(s string, desiredByteOffset int) (int, bool) {
	if desiredByteOffset == 0 {
		return 0, true
	}

	currentByteOffset, i := 0, 0

	for i < len(s) {
		currentByteOffset += 1

		// Skip escape sequences
		if s[i] != '\\' {
			// Single plain byte, not an escape sequence.
			i++
		} else if ddd.Is(s[i+1:]) {
			// Skip backslash and DDD.
			i += 4
		} else if len(s[i+1:]) < 1 {
			// No character following the backslash; that's an error.
			return 0, false
		} else {
			// Skip backslash and following byte.
			i += 2
		}

		if currentByteOffset >= desiredByteOffset {
			return i, true
		}
	}

	return -1, true
}

// A remainder of the rdata with embedded spaces, return the parsed string (sans the spaces)
// or an error.
func endingToString(c *dnslex.Lexer, errstr string) (string, *ParseError) {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	l, _ := c.Next() // dnslex.String
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		if l.Err {
			return "", &ParseError{err: errstr, lex: l}
		}
		switch l.Value {
		case dnslex.String:
			sb.WriteString(l.Token)
		case dnslex.Blank: // Ok
		default:
			return "", &ParseError{err: errstr, lex: l}
		}
		l, _ = c.Next()
	}
	return sb.String(), nil
}

// A remainder of the rdata with embedded spaces, split on unquoted whitespace
// and return the parsed string slice or an error
func endingToTxtSlice(c *dnslex.Lexer, errstr string) ([]string, *ParseError) {
	// Get the remaining data until we see a dnslex.Newline
	l, _ := c.Next()
	if l.Err {
		return nil, &ParseError{err: errstr, lex: l}
	}

	// Build the slice
	s := make([]string, 0)
	quote := false
	empty := false
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		if l.Err {
			return nil, &ParseError{err: errstr, lex: l}
		}
		switch l.Value {
		case dnslex.String:
			empty = false
			// split up tokens that are larger than 255 into 255-chunks
			sx := []string{}
			p := 0
			for {
				i, ok := escapedStringOffset(l.Token[p:], 255)
				if !ok {
					return nil, &ParseError{err: errstr, lex: l}
				}
				if i != -1 && p+i != len(l.Token) {
					sx = append(sx, l.Token[p:p+i])
				} else {
					sx = append(sx, l.Token[p:])
					break
				}
				p += i
			}
			s = append(s, sx...)
		case dnslex.Blank:
			if quote {
				// dnslex.Blank can only be seen in between txt parts.
				return nil, &ParseError{err: errstr, lex: l}
			}
		case dnslex.Quote:
			if empty && quote {
				s = append(s, "")
			}
			quote = !quote
			empty = true
		default:
			return nil, &ParseError{err: errstr, lex: l}
		}
		l, _ = c.Next()
	}

	if quote {
		return nil, &ParseError{err: errstr, lex: l}
	}

	return s, nil
}

// stringHasPrefixTYPE returns true if the token begins with TYPE or type, and if so parses the type code.
func stringHasPrefixTYPE(token string) (uint16, bool) {
	if len(token) < 4 {
		return 0, false
	}
	if token[0]|0x20 != 't' {
		return 0, false
	}
	if token[1]|0x20 != 'y' {
		return 0, false
	}
	if token[2]|0x20 != 'p' {
		return 0, false
	}
	if token[3]|0x20 != 'e' {
		return 0, false
	}
	typ, err := strconv.ParseUint(token[4:], 10, 16)
	return uint16(typ), err != nil
}

// stringToType is an optimized search in the StringToType map, that handles common types faster.
func stringToType(token string) (uint16, bool) {
	println("TOKEN", token)
	switch len(token) {
	case 1: // A
		if token[0]|0x20 == 'a' {
			return TypeA, true
		}
	case 2: // MX
		switch token[0] | 0x20 {
		case 'm':
			if token[1]|0x20 == 'x' {
				return TypeMX, true
			}
		case 'n':
			if token[1]|0x20 == 's' {
				return TypeNS, true
			}
		case 3: // TXT, PTR
			switch token[0] | 0x20 {
			case 't':
				if token[1]|0x20 == 'x' && token[2]|0x20 == 't' {
					return TypeTXT, true
				}
			case 'p':
				if token[1]|0x20 == 't' && token[2]|0x20 == 'r' {
					return TypePTR, true
				}
			}
		case 4: // AAAA, NSEC
			switch token[0] | 0x20 {
			case 'a':
				if token[1]|0x20 == 'a' && token[2]|0x20 == 'a' && token[3]|0x20 == 'a' {
					return TypeAAAA, true
				}
			case 'n':
				if token[1]|0x20 == 's' && token[2]|0x20 == 'e' && token[3]|0x20 == 'c' {
					return TypeNSEC, true
				}
			}
		case 5: // CNAME, RRSIG, NSEC3
			switch token[0] | 0x20 {
			case 'c':
				if token[1]|0x20 == 'n' && token[2]|0x20 == 'a' && token[3]|0x20 == 'm' && token[4]|0x20 == 'e' {
					return TypeCNAME, true
				}
			case 'r':
				if token[1]|0x20 == 'r' && token[2]|0x20 == 's' && token[3]|0x20 == 'i' && token[4]|0x20 == 'g' {
					return TypeRRSIG, true
				}
			case 'n':
				if token[1]|0x20 == 's' && token[2]|0x20 == 'e' && token[3]|0x20 == 'c' && token[4] == '3' {
					return TypeNSEC3, true
				}
			}
		case 6: // DNSKEY
			if token[0]|0x20 == 'd' && token[1]|0x20 == 'n' && token[2]|0x20 == 's' &&
				token[3]|0x20 == 'k' && token[4]|0x20 == 'e' && token[5]|0x20 == 'y' {
				return TypeDNSKEY, true
			}
		}
	}

	t, ok := StringToType[strings.ToUpper(token)]
	return t, ok
}

func stringToAlgorithm(token string) (uint8, bool) {
	if len(token) < 2 || len(token) > 18 {
		return 0, false
	}

	switch len(token) {
	case 2: // DH
		if (token[0]|0x20 == 'd') && (token[1]|0x20 == 'h') {
			return DH, true
		}
	case 3: // DSA
		if (token[0]|0x20 == 'd') && (token[1]|0x20 == 's') && (token[2]|0x20 == 'a') {
			return DSA, true
		}
	case 5: // ED448
		if (token[0]|0x20 == 'e') && (token[1]|0x20 == 'd') && (token[2] == '4') && (token[3] == '4') && (token[4] == '8') {
			return ED448, true
		}
	case 6: // RSAMD5
		if (token[0]|0x20 == 'r') && (token[1]|0x20 == 's') && (token[2]|0x20 == 'a') &&
			(token[3]|0x20 == 'm') && (token[4]|0x20 == 'd') && (token[5] == '5') {
			return RSAMD5, true
		}
	case 7: // RSASHA1, ED25519
		switch token[0] | 0x20 {
		case 'r': // RSASHA1
			if (token[1]|0x20 == 's') && (token[2]|0x20 == 'a') && (token[3]|0x20 == 's') &&
				(token[4]|0x20 == 'h') && (token[5]|0x20 == 'a') && (token[6] == '1') {
				return RSASHA1, true
			}
		case 'e': // ED25519
			if (token[1]|0x20 == 'd') && (token[2] == '2') && (token[3] == '5') &&
				(token[4] == '5') && (token[5] == '1') && (token[6] == '9') {
				return ED25519, true
			}
		}
	case 8: // ECC-GOST, INDIRECT
		switch token[0] | 0x20 {
		case 'e': // ECC-GOST
			if (token[1]|0x20 == 'c') && (token[2]|0x20 == 'c') && (token[3] == '-') &&
				(token[4]|0x20 == 'g') && (token[5]|0x20 == 'o') && (token[6]|0x20 == 's') && (token[7]|0x20 == 't') {
				return ECCGOST, true
			}
		case 'i': // INDIRECT
			if (token[1]|0x20 == 'n') && (token[2]|0x20 == 'd') && (token[3]|0x20 == 'i') &&
				(token[4]|0x20 == 'r') && (token[5]|0x20 == 'e') && (token[6]|0x20 == 'c') && (token[7]|0x20 == 't') {
				return INDIRECT, true
			}
		}
	case 9: // RSASHA256, RSASHA512
		if (token[0]|0x20 == 'r') && (token[6] == '2' || token[6] == '5') {
			if token[6] == '2' {
				return RSASHA256, true
			}
			return RSASHA512, true
		}
	case 10: // PRIVATEDNS, PRIVATEOID
		switch token[7] | 0x20 {
		case 'd':
			return PRIVATEDNS, true
		case 'o':
			return PRIVATEOID, true
		}
	case 14: // DSA-NSEC3-SHA1
		if token[0]|0x20 == 'd' && token[4] == '-' {
			return DSANSEC3SHA1, true
		}
	case 15: // ECDSAP256SHA256, ECDSAP384SHA384
		switch token[6] | 0x20 {
		case '2':
			return ECDSAP256SHA256, true
		case '3':
			return ECDSAP384SHA384, true
		}
	case 18: // RSASHA1-NSEC3-SHA1
		if token[0]|0x20 == 'r' && token[7] == '-' {
			return RSASHA1NSEC3SHA1, true
		}
	}

	t, ok := StringToAlgorithm[strings.ToUpper(token)]
	return t, ok
}

func stringToClass(token string) (uint16, bool) {
	switch len(token) {
	case 2:
		switch token[0] | 0x20 {
		case 'i': // IN
			if token[1]|0x20 == 'n' {
				return ClassINET, true
			}
		case 'c': // CS or CH
			if token[1]|0x20 == 's' {
				return ClassCSNET, true
			}
			if token[1]|0x20 == 'h' {
				return ClassCHAOS, true
			}
		case 'h': // HS
			if token[1]|0x20 == 's' {
				return ClassHESIOD, true
			}
		}

	case 3: // ANY
		if (token[0]|0x20 == 'a') && (token[1]|0x20 == 'n') && (token[2]|0x20 == 'y') {
			return ClassANY, true
		}

	case 4: // NONE
		if (token[0]|0x20 == 'n') && (token[1]|0x20 == 'o') && (token[2]|0x20 == 'n') && (token[3]|0x20 == 'e') {
			return ClassNONE, true
		}
	}

	return 0, false
}

// stringToCode is an optimized search in the StringToCode map, that handles common types faster.
func stringToCode(token string) (uint16, bool) {
	// TODO(miek)
	t, ok := StringToCode[strings.ToUpper(token)]
	return t, ok
}
