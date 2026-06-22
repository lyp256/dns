package dns

var ed448Verifier func(pub, message, sig []byte) bool

func RegisterED448Verifier(f func(pub, message, sig []byte) bool) {
	ed448Verifier = f
}
