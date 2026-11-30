//go:build arm64 && !purego

package domainforwardproxy

// addNativeARM64 adds n signed bytes to n INT32 scores; n is a positive multiple of four.
//
//go:noescape
func addNativeARM64(scores *int32, weights *int8, n int)

func addNative32(scores *[32]int32, weights *[32]int8) {
	addNativeARM64(&scores[0], &weights[0], 32)
}

func accumulateNativeBucket(scores *[32]int32, weights []int8) {
	n := len(weights) &^ 3
	if n != 0 {
		addNativeARM64(&scores[0], &weights[0], n)
	}
	for i := n; i < len(weights); i++ {
		scores[i] += int32(weights[i])
	}
}
