//go:build arm64 && !purego

#include "textflag.h"

// x has values 0..127, so signed multiplication is exact.
TEXT ·dot16NEON(SB), NOSPLIT, $0-20
	MOVD x+0(FP), R0
	MOVD w+8(FP), R1
	VLD1 (R0), [V0.B16]
	VLD1 (R1), [V1.B16]
	WORD $0x0e21c002 // smull v2.8h, v0.8b, v1.8b
	WORD $0x4e21c003 // smull2 v3.8h, v0.16b, v1.16b
	WORD $0x4e703842 // saddlv s2, v2.8h
	WORD $0x4e703863 // saddlv s3, v3.8h
	VMOV V2.S[0], R2
	VMOV V3.S[0], R3
	ADDW R3, R2
	MOVW R2, ret+16(FP)
	RET

TEXT ·dot16SDOT(SB), NOSPLIT, $0-20
	MOVD x+0(FP), R0
	MOVD w+8(FP), R1
	VLD1 (R0), [V0.B16]
	VLD1 (R1), [V1.B16]
	VEOR V2.B16, V2.B16, V2.B16
	WORD $0x4e819402 // sdot v2.4s, v0.16b, v1.16b
	WORD $0x4eb1b842 // addv s2, v2.4s
	VMOV V2.S[0], R2
	MOVW R2, ret+16(FP)
	RET
