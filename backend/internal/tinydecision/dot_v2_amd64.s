//go:build amd64.v2 && !amd64.v3 && !purego

#include "textflag.h"

TEXT ·dot16(SB), NOSPLIT, $0-20
	MOVQ x+0(FP), AX
	MOVQ w+8(FP), CX
	PMOVZXBW (AX), X0
	PMOVSXBW (CX), X1
	PMADDWL X1, X0
	PMOVZXBW 8(AX), X2
	PMOVSXBW 8(CX), X3
	PMADDWL X3, X2
	PADDD X2, X0
	PHADDD X0, X0
	PHADDD X0, X0
	MOVL X0, ret+16(FP)
	RET
