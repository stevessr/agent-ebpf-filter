//go:build amd64.v3 && !purego

#include "textflag.h"

TEXT ·dot16AVX2(SB), NOSPLIT, $0-20
	MOVQ x+0(FP), AX
	MOVQ w+8(FP), CX
	VPMOVZXBW (AX), Y0
	VPMOVSXBW (CX), Y1
	VPMADDWD Y1, Y0, Y0
	VEXTRACTI128 $1, Y0, X1
	VPADDD X1, X0, X0
	VPHADDD X0, X0, X0
	VPHADDD X0, X0, X0
	VMOVD X0, ret+16(FP)
	VZEROUPPER
	RET

// CPUID.(7,0).EAX gives maximum subleaf; (7,1).EAX[4] is AVX-VNNI.
TEXT ·hasAVXVNNI(SB), NOSPLIT, $0-1
	MOVL $7, AX
	XORL CX, CX
	CPUID
	CMPL AX, $1
	JB unavailable
	MOVL $7, AX
	MOVL $1, CX
	CPUID
	SHRL $4, AX
	ANDL $1, AX
	MOVB AX, ret+0(FP)
	RET
unavailable:
	MOVB $0, ret+0(FP)
	RET

// VEX encoding does not require AVX512VL or ZMM state.
TEXT ·dot16AVXVNNI(SB), NOSPLIT, $0-20
	MOVQ x+0(FP), AX
	MOVQ w+8(FP), CX
	VMOVDQU (AX), X0
	VMOVDQU (CX), X1
	VPXOR X2, X2, X2
	BYTE $0xc4; BYTE $0xe2; BYTE $0x79; BYTE $0x50; BYTE $0xd1 // VEX vpdpbusd xmm2,xmm0,xmm1
	VPHADDD X2, X2, X2
	VPHADDD X2, X2, X2
	VMOVD X2, ret+16(FP)
	VZEROUPPER
	RET
