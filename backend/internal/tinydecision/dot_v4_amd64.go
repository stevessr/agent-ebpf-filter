//go:build amd64.v4 && !purego

package tinydecision

//go:noescape
func dot16VNNI(x *uint8, w *int8) int32
func hasVNNI() bool

var vnni = hasVNNI()

func dot16(x *uint8, w *int8) int32 {
	if vnni {
		return dot16VNNI(x, w)
	}
	if avxVNNI {
		return dot16AVXVNNI(x, w)
	}
	return dot16AVX2(x, w)
}

func Backend() string {
	if vnni {
		return "avx512-vnni"
	}
	if avxVNNI {
		return "avx-vnni"
	}
	return "avx2"
}
