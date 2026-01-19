package dns

import (
	"io"
	"testing"
	"time"
)

// TestMsgReadInfiniteLoop demonstrates a bug in the Msg.Read implementation where
// it fails to adhere to the io.Reader contract.
//
// The current implementation of Msg.Read (in msg.go) resets the internal m.offset to 0
// on every invocation and never returns io.EOF. This causes standard library functions
// like io.Copy or io.ReadAll to loop infinitely, as they expect Read to eventually
// return io.EOF and to progress through the data on subsequent calls.
//
// This bug is particularly visible in ServeMux.refuse (serve_mux.go), which uses
// io.Copy(w, m) to send a REFUSED response. Because of this bug, the response
// never completes and the server may hang or consume excessive resources.
func TestMsgReadInfiniteLoop(t *testing.T) {
	m := new(Msg)
	m.Question = []RR{&A{Hdr: Header{Name: "example.com.", Class: ClassINET}}}

	// Pack the message so m.Data is populated.
	if err := m.Pack(); err != nil {
		t.Fatal(err)
	}

	// We use a channel to detect if io.ReadAll completes.
	done := make(chan struct{})
	go func() {
		// io.ReadAll will call m.Read repeatedly.
		// Since m.Read resets its offset and never returns io.EOF, this hangs.
		_, _ = io.ReadAll(m)
		close(done)
	}()

	select {
	case <-done:
		// If the bug were fixed, io.ReadAll would return correctly.
	case <-time.After(500 * time.Millisecond):
		// Failure here confirms the infinite loop.
		t.Fatal("Test timed out: io.ReadAll failed to complete. Msg.Read is likely resetting the offset and failing to return io.EOF.")
	}
}
