package dns

import (
	"encoding/binary"

	"codeberg.org/miekg/dns/internal/pack"
	"codeberg.org/miekg/dns/internal/unpack"
	"golang.org/x/crypto/cryptobyte"
)

// helper functions called from the generated zmsg.go - among others
// all need to move to internal/pack or internal/unpack

// unpackHeader unpacks an RR header advancing msg.
func unpackHeader(h *Header, msg *cryptobyte.String, msgBuf []byte) (uint16, uint16, error) {
	var err error
	h.Name, err = unpack.Name(msg, msgBuf)
	if err != nil {
		return 0, 0, err
	}
	t := uint16(0)
	rdlength := uint16(0)
	if !msg.ReadUint16(&t) ||
		!msg.ReadUint16(&h.Class) ||
		!msg.ReadUint32(&h.TTL) ||
		!msg.ReadUint16(&rdlength) {
		return t, rdlength, unpack.ErrTruncatedMessage
	}
	return t, rdlength, nil
}

// packHeader packs an RR header, returning the off to the end of the header.
// See PackName for documentation about the compression.
func (h *Header) packHeader(msg []byte, off int, rrtype uint16, compress map[string]uint16) (int, error) {
	if off == len(msg) {
		return off, nil
	}
	off, err := pack.Name(h.Name, msg, off, compress, true)
	if err != nil {
		return len(msg), err
	}
	if off+10 > len(msg) {
		return len(msg), pack.ErrBuf
	}

	binary.BigEndian.PutUint16(msg[off:], rrtype)
	binary.BigEndian.PutUint16(msg[off+2:], h.Class)
	binary.BigEndian.PutUint32(msg[off+4:], h.TTL)
	// binary.BigEndian.PutUint16(msg[off+8:], 0) // The RDLENGTH field will be set later in packRR.
	return off + 10, nil
}
