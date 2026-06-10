package kernel

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

func NewID(prefix string) string {
	var entropy [6]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		panic(fmt.Errorf("read random bytes: %w", err))
	}

	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(entropy[:]))
}
