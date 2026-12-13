package main

// qkdfile.go is the connecting side's QKD key-file loader. The file carries
// BOTH the canonical UUID key ID and the 32-byte key material: the server
// fetches its own copy from the key management entity by the ID this client
// signs on flight 3, so an ID minted locally here would not exist at the
// server's KME and the session could never agree on a seed. The shape mirrors
// the contract's flight-3 framing (one length byte, the ID, the material) and
// is deterministic; the UUID grammar itself is validated by the auth layer
// before any byte leaves.

import (
	"fmt"
	"os"
)

// qkdFileKeyLen is the wire width of a client QKD key file: one length byte,
// the 36-byte canonical UUID key ID, and the 32-byte key material.
const qkdFileKeyLen = 1 + 36 + 32

// loadQKDClientFile reads the client's QKD key file and returns the canonical
// key ID and the key material. A wrong width, a wrong length byte, or an
// unreadable file is a named local error; the UUID grammar is checked by
// auth.ClientEstablish, not here.
func loadQKDClientFile(path string) (string, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	if len(data) != qkdFileKeyLen {
		return "", nil, fmt.Errorf("burrow: QKD key file %s must be %d bytes (id length byte + 36-byte UUID + 32-byte key material), got %d", path, qkdFileKeyLen, len(data))
	}
	if data[0] != 36 {
		return "", nil, fmt.Errorf("burrow: QKD key file %s: id length byte = %d, want 36", path, data[0])
	}
	return string(data[1:37]), data[37:69], nil
}
