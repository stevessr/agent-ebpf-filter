//go:build amd64.v3 && !purego

package tinydecision

//go:noescape
func dot16AVX2(x *uint8, w *int8) int32
