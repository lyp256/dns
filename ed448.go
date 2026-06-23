package dns

const ed448PublicKeySize = 57

type ed448PublicKey []byte

var ed448Verifier func(pub ed448PublicKey, message, sig []byte) bool

func RegisterED448Verifier(f func(pub ed448PublicKey, message, sig []byte) bool) {
	ed448Verifier = f
}
