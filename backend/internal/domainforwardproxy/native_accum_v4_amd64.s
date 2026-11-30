//go:build amd64.v4 && !purego

#include "textflag.h"

TEXT ·addNative32(SB), NOSPLIT, $0-16
	MOVQ scores+0(FP), AX
	MOVQ weights+8(FP), CX
	VPMOVSXBD 0(CX), Z0
	VPMOVSXBD 16(CX), Z1
	VPADDD 0(AX), Z0, Z0
	VPADDD 64(AX), Z1, Z1
	VMOVDQU32 Z0, 0(AX)
	VMOVDQU32 Z1, 64(AX)
	VZEROUPPER
	RET
