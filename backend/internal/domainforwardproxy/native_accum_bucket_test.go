package domainforwardproxy

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestNativeBucketParity(t *testing.T) {
	rng := rand.New(rand.NewSource(123))
	for n := 0; n <= 32; n++ {
		for offset := 0; offset < 16; offset++ {
			for trial := 0; trial < 64; trial++ {
				var got, want [32]int32
				weights := make([]int8, offset+n)[offset:]
				for i := range got {
					got[i] = int32(rng.Uint32())
					want[i] = got[i]
				}
				for i := range weights {
					weights[i] = int8(rng.Intn(256) - 128)
					want[i] += int32(weights[i])
				}
				accumulateNativeBucket(&got, weights)
				if got != want {
					t.Fatalf("label count %d offset %d trial %d: scores differ", n, offset, trial)
				}
			}
		}
	}
}

func BenchmarkNativeBucket(b *testing.B) {
	for _, n := range []int{2, 4, 8, 16, 32} {
		b.Run(fmt.Sprintf("labels_%d", n), func(b *testing.B) {
			var scores [32]int32
			weights := make([]int8, n)
			for i := range weights {
				weights[i] = int8(i*17 - 128)
			}
			b.Run("native", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					accumulateNativeBucket(&scores, weights)
				}
			})
			b.Run("scalar", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					for j, w := range weights {
						scores[j] += int32(w)
					}
				}
			})
		})
	}
}
