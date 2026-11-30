//go:build amd64.v3 && !purego

package tinydecision

import "testing"

func TestAVXExtensionParity(t *testing.T) {
	var x [16]uint8
	var w [16]int8
	for i := range x {
		x[i] = 127
		w[i] = int8(-128 + i)
	}
	want := scalarDot(x[:], w[:])
	if got := dot16AVX2(&x[0], &w[0]); got != want {
		t.Fatalf("AVX2 %d want %d", got, want)
	}
	if !avxVNNI {
		t.Skip("AVX-VNNI unavailable")
	}
	if got := dot16AVXVNNI(&x[0], &w[0]); got != want {
		t.Fatalf("AVX-VNNI %d want %d", got, want)
	}
}
