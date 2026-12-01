//go:build (amd64.v2 || arm64) && !purego

package tinydecision

func dot(x []uint8, w []int8) int32 {
	var sum int32
	i := 0
	for ; i+16 <= len(x); i += 16 {
		sum += dot16(&x[i], &w[i])
	}
	return sum + scalarDot(x[i:], w[i:])
}
