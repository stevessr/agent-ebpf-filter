//go:build amd64.v4 && !purego

#include "textflag.h"

// GOAMD64=v4 already requires OS-enabled AVX-512 state. VNNI is separate.
TEXT ·hasVNNI(SB), NOSPLIT, $0-1
	MOVL $7, AX
	XORL CX, CX
	CPUID
	SHRL $11, CX
	ANDL $1, CX
	MOVB CX, ret+0(FP)
	RET

TEXT ·dot16VNNI(SB), NOSPLIT, $0-20
	MOVQ x+0(FP), AX
	MOVQ w+8(FP), CX
	VMOVDQU (AX), X0
	VMOVDQU (CX), X1
	VPXOR X2, X2, X2
	VPDPBUSD X1, X0, X2
	VPHADDD X2, X2, X2
	VPHADDD X2, X2, X2
	VMOVD X2, ret+16(FP)
	VZEROUPPER
	RET
