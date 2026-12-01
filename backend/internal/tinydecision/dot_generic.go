//go:build (!amd64.v2 && !arm64) || purego

package tinydecision

func dot(x []uint8, w []int8) int32 { return scalarDot(x, w) }
func Backend() string               { return "scalar" }
