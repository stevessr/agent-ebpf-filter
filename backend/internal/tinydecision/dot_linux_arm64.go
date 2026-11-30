//go:build arm64 && linux && !purego

package tinydecision

import (
	"encoding/binary"
	"os"
)

var armDotProd = detectDotProd()

func detectDotProd() bool {
	b, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return false
	}
	for len(b) >= 16 {
		tag := binary.LittleEndian.Uint64(b)
		v := binary.LittleEndian.Uint64(b[8:])
		if tag == 0 {
			break
		}
		if tag == 16 { // AT_HWCAP, HWCAP_ASIMDDP
			return v&(1<<20) != 0
		}
		b = b[16:]
	}
	return false
}
