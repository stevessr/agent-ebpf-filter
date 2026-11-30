//go:build arm64 && !purego

#include "textflag.h"

// Baseline ARMv8-A Advanced SIMD; signed widening, no saturation.
// WORD encodings are checked against AArch64 assembler mnemonics.
TEXT ·addNativeARM64(SB), NOSPLIT, $0-24
	MOVD scores+0(FP), R0
	MOVD weights+8(FP), R1
	MOVD n+16(FP), R2
loop:
	CMP $8, R2
	BLT tail
	VLD1.P 8(R1), [V0.B8]
	VLD1 (R0), [V1.S4, V2.S4]
	WORD $0x0f08a400 // sshll v0.8h, v0.8b, #0
	WORD $0x0e601021 // saddw v1.4s, v1.4s, v0.4h
	WORD $0x4e601042 // saddw2 v2.4s, v2.4s, v0.8h
	VST1.P [V1.S4, V2.S4], 32(R0)
	SUB $8, R2
	B loop
tail:
	CBZ R2, done
	// Exactly four remaining weights; never load eight across the slice end.
	MOVWU (R1), R3
	VMOV R3, V0.S[0]
	VLD1 (R0), [V1.S4]
	WORD $0x0f08a400 // sshll v0.8h, v0.8b, #0
	WORD $0x0e601021 // saddw v1.4s, v1.4s, v0.4h
	VST1 [V1.S4], (R0)
done:
	RET
