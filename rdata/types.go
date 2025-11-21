package rdata

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"codeberg.org/miekg/dns/deleg"
	"codeberg.org/miekg/dns/internal/pool"
	"codeberg.org/miekg/dns/svcb"
)

// NULL RR. See RFC 1035.
type NULL struct {
	Null string `dns:"any"`
}

func (rd *NULL) String() string { return rd.Null }

// CNAME RR. See RFC 1034.
type CNAME struct {
	Target string `dns:"cdomain-name"`
}

func (rd *CNAME) String() string { return rd.Target }

// HINFO RR. See RFC 1034.
type HINFO struct {
	Cpu string
	Os  string
}

func (rd *HINFO) String() string { return sprintTxt([]string{rd.Cpu, rd.Os}) }

// MB RR. See RFC 1035.
type MB struct {
	Mb string `dns:"cdomain-name"`
}

func (rd *MB) String() string { return rd.Mb }

// MG RR. See RFC 1035.
type MG struct {
	Mg string `dns:"cdomain-name"`
}

func (rd *MG) String() string { return rd.Mg }

// MINFO RR. See RFC 1035.
type MINFO struct {
	Rmail string `dns:"cdomain-name"`
	Email string `dns:"cdomain-name"`
}

func (rd *MINFO) String() string { return sprintData(rd.Rmail, rd.Email) }

// MR RR. See RFC 1035.
type MR struct {
	Mr string `dns:"cdomain-name"`
}

func (rd *MR) String() string { return rd.Mr }

// MF RR. See RFC 1035.
type MF struct {
	Mf string `dns:"cdomain-name"`
}

func (rd *MF) String() string { return rd.Mf }

// MD RR. See RFC 1035.
type MD struct {
	Md string `dns:"cdomain-name"`
}

func (rd *MD) String() string { return rd.Md }

// MX RR. See RFC 1035.
type MX struct {
	Preference uint16
	Mx         string `dns:"cdomain-name"`
}

func (rd *MX) String() string { return sprintData(strconv.Itoa(int(rd.Preference)), rd.Mx) }

// AFSDB RR. See RFC 1183.
type AFSDB struct {
	Subtype  uint16
	Hostname string `dns:"domain-name"`
}

func (rd *AFSDB) String() string {
	return sprintData(strconv.Itoa(int(rd.Subtype)), rd.Hostname)
}

// X25 RR. See RFC 1183, Section 3.1.
type X25 struct {
	PSDNAddress string
}

func (rd *X25) String() string { return rd.PSDNAddress }

// ISDN RR. See RFC 1183, Section 3.2.
type ISDN struct {
	Address    string
	SubAddress string
}

func (rd *ISDN) String() string { return sprintTxt([]string{rd.Address, rd.SubAddress}) }

// RT RR. See RFC 1183, Section 3.3.
type RT struct {
	Preference uint16
	Host       string `dns:"domain-name"` // RFC 3597 prohibits compressing records not defined in RFC 1035.
}

func (rd *RT) String() string { return sprintData(strconv.Itoa(int(rd.Preference)), rd.Host) }

// NS RR. See RFC 1035.
type NS struct {
	Ns string `dns:"cdomain-name"`
}

func (rd *NS) String() string { return rd.Ns }

// PTR RR. See RFC 1035.
type PTR struct {
	Ptr string `dns:"cdomain-name"`
}

func (rd *PTR) String() string { return rd.Ptr }

// RP RR. See RFC 1138, Section 2.2.
type RP struct {
	Mbox string `dns:"domain-name"`
	Txt  string `dns:"domain-name"`
}

func (rd *RP) String() string { return sprintData(rd.Mbox, rd.Txt) }

// SOA RR. See RFC 1035.
type SOA struct {
	Ns      string `dns:"cdomain-name"`
	Mbox    string `dns:"cdomain-name"`
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minttl  uint32
}

func (rd *SOA) String() string {
	return sprintData(rd.Ns, rd.Mbox,
		strconv.FormatInt(int64(rd.Serial), 10),
		strconv.FormatInt(int64(rd.Refresh), 10),
		strconv.FormatInt(int64(rd.Retry), 10),
		strconv.FormatInt(int64(rd.Expire), 10),
		strconv.FormatInt(int64(rd.Minttl), 10))
}

// TXT RR. See RFC 1035.
type TXT struct {
	Txt []string `dns:"txt"`
}

func (rd *TXT) String() string { return sprintTxt(rd.Txt) }

// SPF RR. See RFC 4408, Section 3.1.1.
type SPF struct {
	Txt []string `dns:"txt"`
}

func (rd *SPF) String() string { return sprintTxt(rd.Txt) }

// AVC RR. See https://www.iana.org/assignments/dns-parameters/AVC/avc-completed-template.
type AVC struct {
	Txt []string `dns:"txt"`
}

func (rd *AVC) String() string { return sprintTxt(rd.Txt) }

// SRV RR. See RFC 2782.
type SRV struct {
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string `dns:"domain-name"`
}

func (rd *SRV) String() string {
	return sprintData(strconv.Itoa(int(rd.Priority)),
		strconv.Itoa(int(rd.Weight)),
		strconv.Itoa(int(rd.Port)), rd.Target)
}

// NAPTR RR. See RFC 2915.
type NAPTR struct {
	Order       uint16
	Preference  uint16
	Flags       string
	Service     string
	Regexp      string
	Replacement string `dns:"domain-name"`
}

func (rd *NAPTR) String() string {
	sprintData(sb, strconv.Itoa(int(rd.Order)), strconv.Itoa(int(rd.Preference)))

	sb.WriteByte(' ')
	sb.WriteByte('"')
	sb.WriteString(rd.Flags)
	sb.WriteByte('"')

	sb.WriteByte(' ')
	sb.WriteByte('"')
	sb.WriteString(rd.Service)
	sb.WriteByte('"')

	sb.WriteByte(' ')
	sb.WriteByte('"')
	sb.WriteString(rd.Regexp)
	sb.WriteByte('"')
	sb.WriteByte(' ')

	sb.WriteString(rd.Replacement)
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// CERT RR. See RFC 4398.
type CERT struct {
	Type        uint16
	KeyTag      uint16
	Algorithm   uint8
	Certificate string `dns:"base64"`
}

func (rd *CERT) String() string {
	if certtype, ok := CertTypeToString[rd.Type]; !ok {
		sb.WriteString(strconv.Itoa(int(rd.Type)))
	} else {
		sb.WriteString(certtype)
	}

	sb.WriteByte(' ')
	sb.WriteString(strconv.Itoa(int(rd.KeyTag)))
	sb.WriteByte(' ')

	if algorithm, ok := AlgorithmToString[rd.Algorithm]; ok {
		sb.WriteString(algorithm)
	} else {
		sb.WriteString(strconv.Itoa(int(rd.Algorithm)))
	}
	sb.WriteByte(' ')

	sb.WriteString(rd.Certificate)
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// DNAME RR. See RFC 2672.
type DNAME struct {
	Target string `dns:"domain-name"`
}

func (rd *DNAME) String() string { return rd.Target }

// A RR. See RFC 1035.
type A struct {
	A net.IP `dns:"a"`
}

func (rd *A) String() string {
	if rd.A == nil {
		return ""
	}
	return rd.A.String()
}

// AAAA RR. See RFC 3596.
type AAAA struct {
	AAAA net.IP `dns:"aaaa"`
}

func (rd *AAAA) String() string {
	if rd.AAAA == nil {
		return ""
	}

	return rd.AAAA.String()
}

// PX RR. See RFC 2163.
type PX struct {
	Preference uint16
	Map822     string `dns:"domain-name"`
	Mapx400    string `dns:"domain-name"`
}

func (rd *PX) String() string {
	return sprintData(strconv.Itoa(int(rd.Preference)), rd.Map822, rd.Mapx400)
}

// GPOS RR. See RFC 1712.
type GPOS struct {
	Longitude string
	Latitude  string
	Altitude  string
}

func (rd *GPOS) String() string { return sprintData(rd.Longitude, rd.Latitude, rd.Altitude) }

// LOC RR. See RFC 1876.
type LOC struct {
	Version   uint8
	Size      uint8
	HorizPre  uint8
	VertPre   uint8
	Latitude  uint32
	Longitude uint32
	Altitude  uint32
}

// cmToM takes a cm value expressed in RFC 1876 SIZE mantissa/exponent
// format and returns a string in m (two decimals for the cm).
func cmToM(x uint8) string {
	m := x & 0xf0 >> 4
	e := x & 0x0f

	if e < 2 {
		if e == 1 {
			m *= 10
		}

		return fmt.Sprintf("0.%02d", m)
	}

	s := fmt.Sprintf("%d", m)
	for e > 2 {
		s += "0"
		e--
	}
	return s
}

// Various constants used in the LOC RR. See RFC 1876.
const (
	LOCEquator       = 1 << 31 // RFC 1876, Section 2.
	LOCPrimemeridian = 1 << 31 // RFC 1876, Section 2.
	LOCHours         = 60 * 1000
	LOCDegrees       = 60 * LOCHours
	LOCAltitudebase  = 100000
)

func (rd *LOC) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	lat := rd.Latitude
	ns := "N"
	if lat > LOCEquator {
		lat = lat - LOCEquator
	} else {
		ns = "S"
		lat = LOCEquator - lat
	}
	h := lat / LOCDegrees
	lat = lat % LOCDegrees
	m := lat / LOCHours
	lat = lat % LOCHours

	sb.WriteString(fmt.Sprintf("%02d %02d %0.3f %s ", h, m, float64(lat)/1000, ns))

	lon := rd.Longitude
	ew := "E"
	if lon > LOCPrimemeridian {
		lon = lon - LOCPrimemeridian
	} else {
		ew = "W"
		lon = LOCPrimemeridian - lon
	}
	h = lon / LOCDegrees
	lon = lon % LOCDegrees
	m = lon / LOCHours
	lon = lon % LOCHours

	sb.WriteString(fmt.Sprintf("%02d %02d %0.3f %s ", h, m, float64(lon)/1000, ew))

	alt := float64(rd.Altitude) / 100
	alt -= LOCAltitudebase
	if rd.Altitude%100 != 0 {
		sb.WriteString(fmt.Sprintf("%.2fm ", alt))
	} else {
		sb.WriteString(fmt.Sprintf("%.0fm ", alt))
	}

	sb.WriteString(cmToM(rd.Size) + "m ")
	sb.WriteString(cmToM(rd.HorizPre) + "m ")
	sb.WriteString(cmToM(rd.VertPre) + "m")
	return sb.String()
}

// RRSIG RR. See RFC 4034 and RFC 3755.
type RRSIG struct {
	TypeCovered uint16
	Algorithm   uint8
	Labels      uint8
	OrigTTL     uint32
	Expiration  uint32
	Inception   uint32
	KeyTag      uint16
	SignerName  string `dns:"domain-name"`
	Signature   string `dns:"base64"`
}

func (rd *RRSIG) String() string {
	return sprintData(sprintType(rd.TypeCovered),
		strconv.Itoa(int(rd.Algorithm)),
		strconv.Itoa(int(rd.Labels)),
		strconv.FormatInt(int64(rd.OrigTTL), 10),
		dnsutilTimeToString(rd.Expiration),
		dnsutilTimeToString(rd.Inception),
		strconv.Itoa(int(rd.KeyTag)),
		rd.SignerName,
		rd.Signature)
}

// NSEC RR. See RFC 4034 and RFC 3755.
type NSEC struct {
	NextDomain string   `dns:"domain-name"`
	TypeBitMap []uint16 `dns:"nsec"`
}

func (rd *NSEC) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	sb.WriteString(rd.NextDomain)
	for _, t := range rd.TypeBitMap {
		sb.WriteByte(' ')
		sb.WriteString(sprintType(t))
	}
	return sb.String()
}

// DS RR. See RFC 4034 and RFC 3658.
type DS struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string `dns:"hex"`
}

func (rd *DS) String() string {
	return sprintData(strconv.Itoa(int(rd.KeyTag)),
		strconv.Itoa(int(rd.Algorithm)),
		strconv.Itoa(int(rd.DigestType)),
		strings.ToUpper(rd.Digest))
}

// KX RR. See RFC 2230.
type KX struct {
	Preference uint16
	Exchanger  string `dns:"domain-name"`
}

func (rd *KX) String() string { return sprintData(strconv.Itoa(int(rd.Preference)), rd.Exchanger) }

// TA RR. See http://www.watson.org/~weiler/INI1999-19.pdf.
type TA struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string `dns:"hex"`
}

func (rd *TA) String() string {
	return sprintData(strconv.Itoa(int(rd.KeyTag)),
		strconv.Itoa(int(rd.Algorithm)),
		strconv.Itoa(int(rd.DigestType)),
		strings.ToUpper(rd.Digest))
}

// TALINK RR. See https://www.iana.org/assignments/dns-parameters/TALINK/talink-completed-template.
type TALINK struct {
	PreviousName string `dns:"domain-name"`
	NextName     string `dns:"domain-name"`
}

func (rd *TALINK) String() string { return sprintData(rd.PreviousName, rd.NextName) }

// SSHFP RR. See RFC 4255.
type SSHFP struct {
	Algorithm   uint8
	Type        uint8
	FingerPrint string `dns:"hex"`
}

func (rd *SSHFP) String() string {
	return sprintData(strconv.Itoa(int(rd.Algorithm)), strconv.Itoa(int(rd.Type)), strings.ToUpper(rd.FingerPrint))
}

// KEY RR. See RFC 2535.
type KEY struct{ DNSKEY }

// CDNSKEY RR. See RFC 7344.
type CDNSKEY struct{ DNSKEY }

// DNSKEY RR. See RFC 4034 and RFC 3755.
type DNSKEY struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey string `dns:"base64"`
}

func (rd *DNSKEY) String() string {
	return sprintData(strconv.Itoa(int(rd.Flags)),
		strconv.Itoa(int(rd.Protocol)),
		strconv.Itoa(int(rd.Algorithm)),
		rd.PublicKey)
}

// RKEY RR. See https://www.iana.org/assignments/dns-parameters/RKEY/rkey-completed-template.
type RKEY struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey string `dns:"base64"`
}

func (rd *RKEY) String() string {
	return sprintData(strconv.Itoa(int(rd.Flags)),
		strconv.Itoa(int(rd.Protocol)),
		strconv.Itoa(int(rd.Algorithm)),
		rd.PublicKey)
}

// NSAPPTR RR. See RFC 1348.
type NSAPPTR struct {
	Ptr string `dns:"domain-name"`
}

func (rd *NSAPPTR) String() string { return rd.Ptr }

// NSEC3 RR. See RFC 5155.
type NSEC3 struct {
	Hash       uint8
	Flags      uint8
	Iterations uint16
	SaltLength uint8
	Salt       string `dns:"size-hex:SaltLength"`
	HashLength uint8
	NextDomain string   `dns:"size-base32:HashLength"`
	TypeBitMap []uint16 `dns:"nsec"`
}

func (rd *NSEC3) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	sb.WriteString(sprintData(strconv.Itoa(int(rd.Hash)),
		strconv.Itoa(int(rd.Flags)),
		strconv.Itoa(int(rd.Iterations)),
		saltToString(rd.Salt),
		rd.NextDomain))
	for _, t := range rd.TypeBitMap {
		sb.WriteByte(' ')
		sb.WriteString(sprintType(t))
	}
	return sb.String()
}

// NSEC3PARAM RR. See RFC 5155.
type NSEC3PARAM struct {
	Hash       uint8
	Flags      uint8
	Iterations uint16
	SaltLength uint8
	Salt       string `dns:"size-hex:SaltLength"`
}

func (rd *NSEC3PARAM) String() string {
	return sprintData(strconv.Itoa(int(rd.Hash)),
		strconv.Itoa(int(rd.Flags)),
		strconv.Itoa(int(rd.Iterations)),
		saltToString(rd.Salt))
}

// TKEY RR. See RFC 2930.
type TKEY struct {
	Algorithm  string `dns:"domain-name"`
	Inception  uint32
	Expiration uint32
	Mode       uint16
	Error      uint16
	KeySize    uint16
	Key        string `dns:"size-hex:KeySize"`
	OtherLen   uint16
	OtherData  string `dns:"size-hex:OtherLen"`
}

// TKEY has no official presentation format, but this will suffice.
func (rd *TKEY) String() string {
	return sprintData(rd.Algorithm,
		dnsutilTimeToString(rd.Inception),
		dnsutilTimeToString(rd.Expiration),
		strconv.Itoa(int(rd.Mode)),
		strconv.Itoa(int(rd.Error)),
		strconv.Itoa(int(rd.KeySize)),
		rd.Key,
		strconv.Itoa(int(rd.OtherLen)),
		rd.OtherData)
}

// RFC3597 represents an unknown/generic RR. See RFC 3597.
type RFC3597 struct {
	Rdata string `dns:"hex"`
}

// URI RR. See RFC 7553.
type URI struct {
	Priority uint16
	Weight   uint16
	Target   string `dns:"any"` // Target is to be parsed as a sequence of character encoded octets according to RFC 3986.
}

func (rd *URI) String() string {
	return sprintData(strconv.Itoa(int(rd.Priority)), strconv.Itoa(int(rd.Weight)), sprintTxt([]string{rd.Target}))
}

// DHCID RR. See RFC 4701.
type DHCID struct {
	Digest string `dns:"base64"`
}

func (rd *DHCID) String() string { return rd.Digest }

// TLSA RR. See RFC 6698.
type TLSA struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
	Certificate  string `dns:"hex"`
}

func (rd *TLSA) String() string {
	sprintData(sb, strconv.Itoa(int(rd.Usage)),
		strconv.Itoa(int(rd.Selector)),
		strconv.Itoa(int(rd.MatchingType)),
		rd.Certificate)
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// SMIMEA RR. See RFC 8162.
type SMIMEA struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
	Certificate  string `dns:"hex"`
}

func (rd *SMIMEA) String() string {
	sprintData(sb, strconv.Itoa(int(rd.Usage)), strconv.Itoa(int(rd.Selector)), strconv.Itoa(int(rd.MatchingType)))

	// Every Nth char needs a space on this output. If we output
	// this as one giant line, we can't read it can in because in some cases
	// the cert length overflows scan.maxTok (2048).
	sx := splitN(rd.Certificate, 1024) // conservative value here
	sb.WriteByte(' ')
	sb.WriteString(strings.Join(sx, " "))
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// HIP RR. See RFC 8005.
type HIP struct {
	HitLength          uint8
	PublicKeyAlgorithm uint8
	PublicKeyLength    uint16
	Hit                string   `dns:"size-hex:HitLength"`
	PublicKey          string   `dns:"size-base64:PublicKeyLength"`
	RendezvousServers  []string `dns:"domain-name"`
}

func (rd *HIP) String() string {
	sprintData(sb, strconv.Itoa(int(rd.PublicKeyAlgorithm)), rd.Hit, rd.PublicKey)
	for _, d := range rd.RendezvousServers {
		sb.WriteByte(' ')
		sb.WriteString(d)
	}
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// NINFO RR. See https://www.iana.org/assignments/dns-parameters/NINFO/ninfo-completed-template.
type NINFO struct {
	ZSData []string `dns:"txt"`
}

func (rd *NINFO) String() string {
	sb.WriteString(sprintTxt(rd.ZSData))
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// NID RR. See RFC 6742.
type NID struct {
	Preference uint16
	NodeID     uint64
}

func (rd *NID) String() string {
	sb.WriteString(strconv.Itoa(int(rd.Preference)))
	node := fmt.Sprintf("%0.16x", rd.NodeID)
	sb.WriteByte(' ')
	sb.WriteString(node[0:4])
	sb.WriteByte(':')
	sb.WriteString(node[4:8])
	sb.WriteByte(':')
	sb.WriteString(node[8:12])
	sb.WriteByte(':')
	sb.WriteString(node[12:16])
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// L32 RR, See RFC 6742.
type L32 struct {
	Preference uint16
	Locator32  net.IP `dns:"a"`
}

func (rd *L32) String() string {
	sb.WriteString(strconv.Itoa(int(rd.Preference)))
	if rd.Locator32 == nil {
		s := sb.String()
		builderPool.Put(*sb)
		return s
	}
	sb.WriteByte(' ')
	sb.WriteString(rd.Locator32.String())
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// L64 RR, See RFC 6742.
type L64 struct {
	Preference uint16
	Locator64  uint64
}

func (rd *L64) String() string {
	sb.WriteString(strconv.Itoa(int(rd.Preference)))
	node := fmt.Sprintf("%0.16X", rd.Locator64)
	sb.WriteByte(' ')
	sb.WriteString(node[0:4])
	sb.WriteByte(':')
	sb.WriteString(node[4:8])
	sb.WriteByte(':')
	sb.WriteString(node[8:12])
	sb.WriteByte(':')
	sb.WriteString(node[12:16])
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// LP RR. See RFC 6742.
type LP struct {
	Preference uint16
	Fqdn       string `dns:"domain-name"`
}

func (rd *LP) String() string {
	sprintData(sb, strconv.Itoa(int(rd.Preference)), rd.Fqdn)
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// EUI48 RR. See RFC 7043.
type EUI48 struct {
	Address uint64 `dns:"uint48"`
}

func (rd *EUI48) String() string { return euiToString(rd.Address, 48) }

// EUI64 RR. See RFC 7043.
type EUI64 struct {
	Address uint64
}

func (rd *EUI64) String() string { return euiToString(rd.Address, 64) }

// CAA RR. See RFC 6844.
type CAA struct {
	Flag  uint8
	Tag   string
	Value string `dns:"any"` // Value is the character-string encoding of the value field as specified in RFC 1035, Section 5.1.
}

func (rd *CAA) String() string {
	sprintData(sb, strconv.Itoa(int(rd.Flag)), rd.Tag, sprintTxt([]string{rd.Value}))
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// UID RR. Deprecated, IANA-Reserved.
type UID struct {
	Uid uint32
}

func (rd *UID) String() string {
	sb.WriteString(strconv.FormatInt(int64(rd.Uid), 10))
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// GID RR. Deprecated, IANA-Reserved.
type GID struct {
	Gid uint32
}

func (rd *GID) String() string {
	sb.WriteString(strconv.FormatInt(int64(rd.Gid), 10))
	s := sb.String()
	builderPool.Put(*sb)
	return s
}

// UINFO RR. Deprecated, IANA-Reserved.
type UINFO struct {
	Uinfo string
}

func (rd *UINFO) String() string { return sprintTxt([]string{rd.Uinfo}) }

// EID RR. See http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt.
type EID struct {
	Endpoint string `dns:"hex"`
}

func (rd *EID) String() string { return rd.Endpoint }

// NIMLOC RR. See http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt.
type NIMLOC struct {
	Locator string `dns:"hex"`
}

func (rd *NIMLOC) String() string { return rd.Locator }

// OPENPGPKEY RR. See RFC 7929.
type OPENPGPKEY struct {
	PublicKey string `dns:"base64"`
}

func (rd *OPENPGPKEY) String() string { return rd.PublicKey }

// CSYNC RR. See RFC 7477.
type CSYNC struct {
	Serial     uint32
	Flags      uint16
	TypeBitMap []uint16 `dns:"nsec"`
}

func (rd *CSYNC) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	sb.WriteString(sprintData(strconv.FormatInt(int64(rd.Serial), 10), strconv.Itoa(int(rd.Flags))))
	for _, t := range rd.TypeBitMap {
		sb.WriteByte(' ')
		sb.WriteString(sprintType(t))
	}
	return sb.String()
}

// ZONEMD RR, RFC 8976.
type ZONEMD struct {
	Serial uint32
	Scheme uint8
	Hash   uint8
	Digest string `dns:"hex"`
}

func (rd *ZONEMD) String() string {
	return sprintData(strconv.Itoa(int(rd.Serial)), strconv.Itoa(int(rd.Scheme)), strconv.Itoa(int(rd.Hash)), rd.Digest)
}

type OPT struct {
	Options []EDNS0 `dns:"opt"`
}

func (rd *OPT) String() string { return "" }

// RESINFO RR. See RFC 9606.
type RESINFO struct {
	Txt []string `dns:"txt"`
}

func (rd *RESINFO) String() string { sprintTxt(rd.Txt) }

// SVCB RR. See RFC 9460.
type SVCB struct {
	Priority uint16      // If zero, Value must be empty or discarded by the user of this library.
	Target   string      `dns:"domain-name"`
	Value    []svcb.Pair `dns:"pairs"`
}

func (rd *SVCB) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	sb.WriteString(strconv.Itoa(int(rd.Priority)))
	sb.WriteByte(' ')
	sb.WriteString(rd.Target)
	for _, p := range rd.Value {
		sb.WriteByte(' ')
		k := svcb.PairToKey(p)
		sb.WriteString(svcb.KeyToString(k))
		sb.WriteByte('=')
		sb.WriteByte('"')
		sb.WriteString(p.String())
		sb.WriteByte('"')
	}
	return sb.String()
}

// HTTPS RR. See RFC 9460.
type HTTPS struct{ SVCB }

func (rd *HTTPS) String() string { return rd.SVCB.String() }

// DELEG RR. See draft https://datatracker.ietf.org/doc/draft-ietf-deleg/.
type DELEG struct {
	Value []deleg.Info `dns:"infos"`
}

func (rd *DELEG) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	for _, i := range rd.Value {
		sb.WriteByte(' ')
		k := deleg.InfoToKey(i)
		sb.WriteString(deleg.KeyToString(k))
		sb.WriteByte('=')
		sb.WriteByte('"')
		sb.WriteString(i.String())
		sb.WriteByte('"')
	}
	return sb.String()
}

type DELEGI struct{ DELEG }

func (rd *DELEGI) String() string { return rd.DELEG.String() }

// See RFC 9859
type DSYNC struct {
	Type   uint16
	Scheme uint8
	Port   uint16
	Target string `dns:"domain-name"`
}

func (rd *DSYNC) String() string {
	sb := builderPool.Get()
	defer builderPool.Put(sb)
	sb.WriteString(TypeToString[rd.Type])
	sb.WriteByte(' ')
	if rd.Scheme == 1 {
		sb.WriteString("NOTIFY")
	} else {
		sb.WriteString(strconv.Itoa(int(rd.Scheme)))
	}
	sb.WriteByte(' ')

	sb.WriteString(strconv.Itoa(int(rd.Port)))
	sb.WriteByte(' ')
	sb.WriteString(rd.Target)

	return sb.String()
}

// Meta RRs

type TSIG struct {
	Algorithm  string `dns:"domain-name"` // Algorithm is encoded as a name, see HmacSHAXXX contstants.
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
	MACSize    uint16
	MAC        string `dns:"size-hex:MACSize"`
	OrigID     uint16 // OrigID is the original message ID, when creating a TSIG this should be set to the message ID.
	Error      uint16
	OtherLen   uint16
	OtherData  string `dns:"size-hex:OtherLen"`
}

func (rd *TSIG) String() string {
	return sprintData(sb, rd.Algorithm, tsigTimeToString(rd.TimeSigned),
		strconv.Itoa(int(rd.Fudge)), strconv.Itoa(int(rd.MACSize)),
		strings.ToUpper(rd.MAC), strconv.Itoa(int(rd.OrigID)),
		strconv.Itoa(int(rd.Error)), strconv.Itoa(int(rd.OtherLen)), rd.OtherData)
}

var builderPool = &pool.Builder{Pool: sync.Pool{New: func() any { return strings.Builder{} }}}
