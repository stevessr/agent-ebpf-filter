//go:build arm64 && !purego

package tinydecision

//go:noescape
func dot16NEON(x *uint8, w *int8) int32

//go:noescape
func dot16SDOT(x *uint8, w *int8) int32

func dot16(x *uint8, w *int8) int32 {
	if armDotProd {
		return dot16SDOT(x, w)
	}
	return dot16NEON(x, w)
}

func Backend() string {
	if armDotProd {
		return "neon-sdot"
	}
	return "neon"
}
