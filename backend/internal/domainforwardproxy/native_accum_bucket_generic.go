//go:build !arm64 || purego

package domainforwardproxy

func accumulateNativeBucket(scores *[32]int32, weights []int8) {
	if len(weights) == 32 {
		addNative32(scores, (*[32]int8)(weights))
		return
	}
	for i, w := range weights {
		scores[i] += int32(w)
	}
}
