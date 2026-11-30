//go:build amd64.v4 && !purego

package tinydecision

import "testing"

func TestV4FallbackParity(t *testing.T) {
	var x [16]uint8
	var w [16]int8
	for i := range x {
		x[i] = uint8(127 - i)
		w[i] = int8(i - 128)
	}
	want := scalarDot(x[:], w[:])
	if got := dot16AVX2(&x[0], &w[0]); got != want {
		t.Fatalf("baseline %d want %d", got, want)
	}
	if vnni {
		if got := dot16VNNI(&x[0], &w[0]); got != want {
			t.Fatalf("extension %d want %d", got, want)
		}
	}
}
