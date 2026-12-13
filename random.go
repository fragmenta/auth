package auth

import (
	"crypto/rand"
	"crypto/subtle"
)

// RandomToken generates a random token 32 bytes long,
// or at a specified length if arguments are provided.
func RandomToken(args ...int) []byte {
	length := 32
	if len(args) > 0 && args[0] != 0 {
		length = args[0]
	}
	b := make([]byte, length)
	// rand.Read() never returns an error, it crashes the program if the OS random source fails
	rand.Read(b)
	return b
}

// CheckRandomToken performs a comparison of two tokens
// resistant to timing attacks.
func CheckRandomToken(a, b []byte) bool {
	return (subtle.ConstantTimeCompare(a, b) == 1)
}
