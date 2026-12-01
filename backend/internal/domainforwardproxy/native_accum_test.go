package domainforwardproxy

import (
	"math/rand"
	"testing"
)

func TestNativeAccumParity(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for trial := 0; trial < 512; trial++ {
		var got, want [32]int32
		var weights [32]int8
		for i := range got {
			got[i] = int32(rng.Uint32())
			want[i] = got[i]
		}
		for step := 0; step < 32; step++ {
			for i := range weights {
				weights[i] = int8(rng.Intn(256) - 128)
				want[i] += int32(weights[i])
			}
			addNative32(&got, &weights)
			if got != want {
				t.Fatalf("trial %d step %d: scores differ", trial, step)
			}
		}
	}
}

func BenchmarkNativeAccum32(b *testing.B) {
	var scores [32]int32
	var weights [32]int8
	for i := range weights {
		weights[i] = int8(i*7 - 128)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		addNative32(&scores, &weights)
	}
}
