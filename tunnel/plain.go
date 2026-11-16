package tunnel

// plainCipher is the identity policy: Encrypt and Decrypt return the input
// unchanged. It ignores the seed.
type plainCipher struct{}

// NewPlain constructs the identity policy.
func NewPlain(seed []byte) (Cipher, error) {
	return &plainCipher{}, nil
}

func (c *plainCipher) Name() string { return "plain" }

func (c *plainCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	return pt, nil
}

func (c *plainCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	return ct, nil
}

func (c *plainCipher) Overhead() int { return 0 }
