package dns

// For ED448 verification, an external verifier func needs to be registered
// Example:

// import "github.com/cloudflare/circl/sign/ed448"
// dns.RegisterED448Verifier(func(pub ed448PublicKey, message []byte, sig []byte) bool {
// 	return ed448.Verify(ed448.PublicKey(pub), message, sig, "")
// })

const ed448PublicKeySize = 57

type ED448PublicKey []byte

var ed448Verifier func(pub ED448PublicKey, message, sig []byte) bool

func RegisterED448Verifier(f func(pub ED448PublicKey, message, sig []byte) bool) {
	ed448Verifier = f
}
