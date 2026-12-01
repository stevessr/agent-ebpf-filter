package tinydecision

// K24 input/state lanes are restricted to 0..127; weights are signed INT8.
func scalarDot(x []uint8, w []int8) int32 {
	var sum int32
	for i, v := range x {
		sum += int32(v) * int32(w[i])
	}
	return sum
}
