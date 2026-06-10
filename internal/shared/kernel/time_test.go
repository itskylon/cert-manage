package kernel_test

import (
	"testing"

	"certificate-platform/internal/shared/kernel"
)

func TestSystemClockNowReturnsNonZeroTime(t *testing.T) {
	clock := kernel.SystemClock{}

	if clock.Now().IsZero() {
		t.Fatal("expected non-zero current time")
	}
}
