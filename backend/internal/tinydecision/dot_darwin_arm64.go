//go:build arm64 && darwin && !purego

package tinydecision

import "syscall"

var armDotProd = detectDotProd()

func detectDotProd() bool {
	v, err := syscall.SysctlUint32("hw.optional.arm.FEAT_DotProd")
	return err == nil && v == 1
}
