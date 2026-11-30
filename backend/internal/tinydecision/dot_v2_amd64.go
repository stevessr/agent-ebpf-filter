//go:build amd64.v2 && !amd64.v3 && !purego

package tinydecision

//go:noescape
func dot16(x *uint8, w *int8) int32
func Backend() string { return "sse4.1" }
