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

// TestTSIGVerifyWithOPT simulates receiving a TSIG-signed message from an
// implementation (e.g. BIND, Knot) that includes EDNS OPT alongside TSIG
// in the additional section (ARCOUNT=2). After Unpack(), OPT is moved from
// Extra to Pseudo, making len(Extra) smaller than the wire ARCOUNT.
// TSIGVerify must use the wire ARCOUNT per RFC 8945 §4.3.2.
func TestTSIGVerifyWithOPT(t *testing.T) {
	hmac := HmacTSIG{Secret: tsigSecret}
	tsig := NewTSIG("example.", HmacSHA256, 0)

	// Step 1: Build the base message (question only) and pack it.
	m := NewMsg("miek.nl.", TypeMX)
	m.ID = 3
	m.Pack()

	// Step 2: Pack an OPT record to insert into the additional section.
	opt := &OPT{}
	opt.Hdr.Name = "."
	opt.SetUDPSize(4096)
	optBuf := make([]byte, opt.Len())
	_, optLen, err := packRR(opt, optBuf, 0, nil)
	if err != nil {
		t.Fatalf("failed to pack OPT: %s", err)
	}
	optBuf = optBuf[:optLen]

	// Step 3: Construct the pre-sign wire data: message + OPT, ARCOUNT=1.
	// Per RFC 8945 §4.3.2, the MAC covers the message with all non-TSIG
	// additional records (including OPT) and ARCOUNT decremented by 1 (for TSIG).
	preSign := make([]byte, len(m.Data)+optLen)
	copy(preSign, m.Data)
	copy(preSign[len(m.Data):], optBuf)
	binary.BigEndian.PutUint16(preSign[10:], 1) // ARCOUNT=1 (OPT only, no TSIG yet)

	// Step 4: Compute MAC over the pre-sign data + TSIG variables.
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

	// Step 5: Pack the signed TSIG and build the final wire: message + OPT + TSIG.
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
	binary.BigEndian.PutUint16(wire[10:], 2) // ARCOUNT=2 (OPT + TSIG)

	// Step 6: Simulate receiving side — unpack moves OPT and TSIG to Pseudo.
	received := new(Msg)
	received.Data = make([]byte, len(wire))
	copy(received.Data, wire)
	if err := received.Unpack(); err != nil {
		t.Fatalf("failed to unpack: %s", err)
	}
	if len(received.Extra) != 0 {
		t.Errorf("expected len(Extra)=0 after unpack, got %d", len(received.Extra))
	}

	// Step 7: Verify — this fails without the fix because TSIGVerify uses
	// len(Extra)=0 instead of wire ARCOUNT=2 to find the TSIG offset.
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
