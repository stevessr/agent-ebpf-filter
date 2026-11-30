//go:build amd64.v3 && !amd64.v4 && !purego

package domainforwardproxy

// addNative32 adds signed INT8 lanes to INT32 scores (modulo 2^32).
//
//go:noescape
func addNative32(scores *[32]int32, weights *[32]int8)
