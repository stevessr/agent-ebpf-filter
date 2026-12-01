//go:build (!amd64.v2 && !arm64) || purego

package domainforwardproxy

func addNative32(scores *[32]int32, weights *[32]int8) {
	for i, w := range weights {
		scores[i] += int32(w)
	}
}
