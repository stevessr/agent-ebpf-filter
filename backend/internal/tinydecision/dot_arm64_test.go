//go:build arm64 && !purego

package tinydecision

import "testing"

func TestARMFallbackParity(t *testing.T) {
	var x [16]uint8
	var w [16]int8
	for i := range x {
		x[i] = uint8(127 - i)
		w[i] = int8(i - 128)
	}
	want := scalarDot(x[:], w[:])
	if got := dot16NEON(&x[0], &w[0]); got != want {
		t.Fatalf("baseline %d want %d", got, want)
	}
	if armDotProd {
		if got := dot16SDOT(&x[0], &w[0]); got != want {
			t.Fatalf("extension %d want %d", got, want)
		}
	}
}
