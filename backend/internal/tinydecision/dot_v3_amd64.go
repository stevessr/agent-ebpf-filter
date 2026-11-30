//go:build amd64.v3 && !amd64.v4 && !purego

package tinydecision

func dot16(x *uint8, w *int8) int32 {
	if avxVNNI {
		return dot16AVXVNNI(x, w)
	}
	return dot16AVX2(x, w)
}

func Backend() string {
	if avxVNNI {
		return "avx-vnni"
	}
	return "avx2"
}
