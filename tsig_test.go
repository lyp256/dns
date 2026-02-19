package dns

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"
)

func newMsgWithTSIG() *Msg {
	m := NewMsg("miek.nl.", TypeMX)
	m.ID = 3
	m.Pseudo = []RR{NewTSIG("example.", HmacSHA256, 0)}
	m.Pack()
	return m
}

var tsigSecret = []byte("blaat")

func TestTSIG(t *testing.T) {
	testcases := []struct {
		name        string
		transformFn func(m *Msg)
		err         error
	}{
		{"signverify", nil, nil},
		{"signverify-changed-id", func(m *Msg) { binary.BigEndian.PutUint16(m.Data[0:2], 42) }, nil},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMsgWithTSIG()
			option := TSIGOption{}
			hmac := HmacTSIG{Secret: tsigSecret}
			if err := TSIGSign(m, hmac, &option); err != nil {
				t.Fatalf("failed to sign: %s", err)
			}

			if tc.transformFn != nil {
				tc.transformFn(m)
			}

			option.RequestMAC = "" // Negate this from TSIGSign, as TSIGVerify is supposed to be running on a different machine normally.

			err := TSIGVerify(m, hmac, &option)
			if err != tc.err {
				t.Fatalf("expected %v error, got: %s", tc.err, err)
			}
		})
	}
}

// TestTSIGSignVerifyWithOPT tests the full round-trip: sign a message that
// contains both OPT and TSIG in the additional section (ARCOUNT=2), then
// verify it on the receiving side after Unpack(). This exercises the fix in
// both TSIGSign and TSIGVerify to use the wire ARCOUNT instead of len(Extra).
func TestTSIGSignVerifyWithOPT(t *testing.T) {
	m := NewMsg("miek.nl.", TypeMX)
	m.ID = 3
	m.UDPSize = 4096 // triggers OPT in additional section
	m.Pseudo = append(m.Pseudo, NewTSIG("example.", HmacSHA256, 0))
	m.Pack()

	hmac := HmacTSIG{Secret: tsigSecret}
	option := TSIGOption{}
	if err := TSIGSign(m, &hmac, &option); err != nil {
		t.Fatalf("failed to sign: %s", err)
	}

	// Wire must have ARCOUNT=2 (OPT + TSIG).
	arcount := binary.BigEndian.Uint16(m.Data[10:])
	if arcount != 2 {
		t.Fatalf("expected wire ARCOUNT=2 (OPT+TSIG), got %d", arcount)
	}

	// Simulate receiving: copy wire, unpack (OPT and TSIG move to Pseudo).
	received := new(Msg)
	received.Data = make([]byte, len(m.Data))
	copy(received.Data, m.Data)
	if err := received.Unpack(); err != nil {
		t.Fatalf("failed to unpack: %s", err)
	}
	if len(received.Extra) != 0 {
		t.Errorf("expected len(Extra)=0 after unpack, got %d", len(received.Extra))
	}

	verifyOpt := TSIGOption{}
	if err := TSIGVerify(received, &hmac, &verifyOpt); err != nil {
		t.Fatalf("TSIGVerify failed with OPT in additional section: %s", err)
	}
}

// TestTSIGVerifyWithOPTWire constructs a wire message with OPT+TSIG
// (ARCOUNT=2) directly, simulating reception from an external implementation
// (e.g. BIND, Knot). The MAC is computed manually following RFC 8945 §4.3.2.
// This tests TSIGVerify in isolation without depending on TSIGSign or isPseudo.
func TestTSIGVerifyWithOPTWire(t *testing.T) {
	hmac := HmacTSIG{Secret: tsigSecret}
	tsig := NewTSIG("example.", HmacSHA256, 0)

	// Build base message (question only).
	m := NewMsg("miek.nl.", TypeMX)
	m.ID = 3
	m.Pack()

	// Pack an OPT record.
	opt := &OPT{}
	opt.Hdr.Name = "."
	opt.SetUDPSize(4096)
	optBuf := make([]byte, opt.Len())
	_, optLen, err := packRR(opt, optBuf, 0, nil)
	if err != nil {
		t.Fatalf("failed to pack OPT: %s", err)
	}
	optBuf = optBuf[:optLen]

	// Build pre-sign wire: message + OPT, ARCOUNT=1 (per RFC 8945 §4.3.2).
	preSign := make([]byte, len(m.Data)+optLen)
	copy(preSign, m.Data)
	copy(preSign[len(m.Data):], optBuf)
	binary.BigEndian.PutUint16(preSign[10:], 1)

	// Compute MAC over pre-sign data + TSIG variables.
	signMsg := &Msg{Pseudo: []RR{tsig}}
	signMsg.Data = preSign
	signOpt := TSIGOption{}
	macbuf, err := tsig.mac(signMsg, signOpt)
	if err != nil {
		t.Fatalf("failed to compute MAC buffer: %s", err)
	}
	mac, err := hmac.Sign(tsig, macbuf, signOpt)
	if err != nil {
		t.Fatalf("failed to sign: %s", err)
	}
	tsig.OrigID = m.ID
	tsig.MAC = hex.EncodeToString(mac)
	tsig.MACSize = uint16(len(tsig.MAC) / 2)
	tsig.TimeSigned = uint64(time.Now().Unix())

	// Pack TSIG and build final wire: message + OPT + TSIG, ARCOUNT=2.
	tsigBuf := make([]byte, tsig.Len())
	_, tsigLen, err := packRR(tsig, tsigBuf, 0, nil)
	if err != nil {
		t.Fatalf("failed to pack TSIG: %s", err)
	}
	tsigBuf = tsigBuf[:tsigLen]

	wire := make([]byte, len(m.Data)+optLen+tsigLen)
	copy(wire, m.Data)
	copy(wire[len(m.Data):], optBuf)
	copy(wire[len(m.Data)+optLen:], tsigBuf)
	binary.BigEndian.PutUint16(wire[10:], 2)

	// Unpack on receiver side: OPT and TSIG move to Pseudo, Extra becomes empty.
	received := new(Msg)
	received.Data = make([]byte, len(wire))
	copy(received.Data, wire)
	if err := received.Unpack(); err != nil {
		t.Fatalf("failed to unpack: %s", err)
	}
	if len(received.Extra) != 0 {
		t.Errorf("expected len(Extra)=0 after unpack, got %d", len(received.Extra))
	}

	// Verify — fails without the fix: TSIGVerify uses len(Extra)=0 instead of
	// wire ARCOUNT=2, truncating m.Data before the OPT and producing a MAC mismatch.
	verifyOpt := TSIGOption{}
	if err := TSIGVerify(received, &hmac, &verifyOpt); err != nil {
		t.Fatalf("TSIGVerify failed with OPT in additional section: %s", err)
	}
}

func TestTSIGSectionExtra(t *testing.T) {
	m := newMsgWithTSIG()
	option := TSIGOption{}
	hmac := HmacTSIG{Secret: tsigSecret}
	if err := TSIGSign(m, hmac, &option); err != nil {
		t.Fatalf("failed to sign: %s", err)
	}
	// After tsig signed, we expect m.Extra == 0, m.Pseudo == 1 and the binary ArCount must be 1
	if len(m.Extra) != 0 {
		t.Errorf("expected m.Extra len to be 0, got %d", len(m.Extra))
	}
	if len(m.Pseudo) != 1 {
		t.Errorf("expected m.Pseudo len to be 1, got %d", len(m.Pseudo))
	}
	arcount := binary.BigEndian.Uint16(m.Data[10:])
	if arcount != 1 {
		t.Errorf("expected binary arcount to be 1, got %d", arcount)
	}
}
