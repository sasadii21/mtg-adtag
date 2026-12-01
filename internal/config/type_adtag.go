package config

import (
	"encoding/hex"
	"fmt"
)

// TypeAdTag is a promoted-channel tag (adtag) as raw bytes. In
// configuration files and on the command line it is written as a
// hex string, as issued by @MTProxybot (for example
// "0123456789abcdef0123456789abcdef" for a 16-byte tag).
//
// The length is encoded in a single byte in ProxyRequest, so a tag
// must be between 1 and 255 bytes long.
type TypeAdTag struct {
	Value []byte
}

// Set parses a hex-encoded adtag.
func (t *TypeAdTag) Set(value string) error {
	if value == "" {
		t.Value = nil

		return nil
	}

	decoded, err := hex.DecodeString(value)
	if err != nil {
		return fmt.Errorf("incorrect adtag value (%v): %w", value, err)
	}

	if len(decoded) == 0 || len(decoded) > 255 {
		return fmt.Errorf("adtag must be between 1 and 255 bytes, got %d", len(decoded))
	}

	t.Value = decoded

	return nil
}

// Get returns the raw adtag bytes, or nil if none is configured.
func (t TypeAdTag) Get() []byte {
	return t.Value
}

func (t *TypeAdTag) UnmarshalText(data []byte) error {
	return t.Set(string(data))
}

func (t TypeAdTag) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

func (t TypeAdTag) String() string {
	if len(t.Value) == 0 {
		return ""
	}

	return hex.EncodeToString(t.Value)
}
