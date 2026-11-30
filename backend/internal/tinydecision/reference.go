// Package tinydecision is an experimental integer reference for K24-R16.
// It has no production hooks or authorization authority.
package tinydecision

import "errors"

const (
	FeatureDim = 24
	StateDim   = 16
	HeadDim    = 4
	InputDim   = FeatureDim + StateDim
	// PayloadBytes excludes serialization headers and Go struct padding.
	PayloadBytes = InputDim*StateDim + StateDim*HeadDim + 4*(StateDim+HeadDim) + StateDim + 2
)

type Features [FeatureDim]uint8
type State [StateDim]uint8
type Logits [HeadDim]int8

// Observation contains only pre-decision metadata already available or
// explicitly classified at the hook. Hook is the zero-based K24 v1 index.
type Observation struct {
	Hook             uint8
	ConfTaint        uint32
	IntegTaint       uint32
	CapMask          uint32
	SpawnBudget      uint32
	Read, Write      bool
	DestinationKnown bool
	NonLoopback      bool
}

func (o Observation) Encode() (Features, error) {
	var x Features
	if o.Hook >= 8 || o.ConfTaint&^uint32(3) != 0 ||
		o.IntegTaint&^uint32(7) != 0 || o.CapMask&^uint32(63) != 0 {
		return x, errors.New("unsupported K24 observation")
	}
	if (o.Hook != 1 && o.Hook != 2) && (o.Read || o.Write) {
		return x, errors.New("file intent on non-file hook")
	}
	if o.Hook < 6 && (o.DestinationKnown || o.NonLoopback) {
		return x, errors.New("destination on non-network hook")
	}
	if o.Hook >= 6 && !o.DestinationKnown {
		return x, errors.New("unknown network destination: abstain")
	}
	x[o.Hook] = 127
	for i := 0; i < 2; i++ {
		if o.ConfTaint&(1<<i) != 0 {
			x[8+i] = 127
		}
	}
	for i := 0; i < 3; i++ {
		if o.IntegTaint&(1<<i) != 0 {
			x[10+i] = 127
		}
	}
	for i := 0; i < 6; i++ {
		if o.CapMask&(1<<i) != 0 {
			x[13+i] = 127
		}
	}
	budget := o.SpawnBudget
	if budget > 127 {
		budget = 127
	}
	x[19] = uint8(budget)
	if o.Read {
		x[20] = 127
	}
	if o.Write {
		x[21] = 127
	}
	if o.DestinationKnown {
		x[22] = 127
	}
	if o.NonLoopback {
		x[23] = 127
	}
	return x, nil
}

// Model is an in-memory reference, not a binary ABI. Call New to validate
// bounds and copy parameters before use. No mutable exported weights afterward.
type Model struct {
	W        [StateDim][InputDim]int8
	B        [StateDim]int32
	Alpha    [StateDim]uint8
	V        [HeadDim][StateDim]int8
	C        [HeadDim]int32
	Shift    uint8
	OutShift uint8
}

type Kernel struct {
	model Model
}

func New(m Model) (*Kernel, error) {
	if m.Shift > 15 || m.OutShift > 15 {
		return nil, errors.New("invalid fixed-point shift")
	}
	const biasBound = 1 << 24
	for j, b := range m.B {
		if b < -biasBound || b > biasBound || m.Alpha[j] > 128 {
			return nil, errors.New("invalid recurrent parameter")
		}
	}
	for _, b := range m.C {
		if b < -biasBound || b > biasBound {
			return nil, errors.New("invalid head bias")
		}
	}
	return &Kernel{model: m}, nil
}

func clip(x, lo, hi int32) int32 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

// Step returns a new state and signed logits. Inputs outside the fixed schema
// abstain via error. State ownership and generation are the caller's concern.
func (k *Kernel) Step(x Features, h State) (State, Logits, error) {
	return k.step(x, h, true)
}

// StepScalar is the architecture-neutral parity oracle.
func (k *Kernel) StepScalar(x Features, h State) (State, Logits, error) {
	return k.step(x, h, false)
}

func (k *Kernel) step(x Features, h State, native bool) (State, Logits, error) {
	var next State
	var logits Logits
	if k == nil {
		return next, logits, errors.New("missing model")
	}
	for _, v := range x {
		if v > 127 {
			return next, logits, errors.New("invalid feature")
		}
	}
	for _, v := range h {
		if v > 127 {
			return next, logits, errors.New("invalid state")
		}
	}
	m := &k.model
	var input [InputDim]uint8
	copy(input[:], x[:])
	copy(input[FeatureDim:], h[:])
	for j := range next {
		a := m.B[j]
		if native {
			a += dot(input[:], m.W[j][:])
		} else {
			a += scalarDot(input[:], m.W[j][:])
		}
		candidate := clip(a>>m.Shift, 0, 127)
		alpha := int32(m.Alpha[j])
		next[j] = uint8(((128-alpha)*int32(h[j]) + alpha*candidate + 64) >> 7)
	}
	for j := range logits {
		a := m.C[j]
		if native {
			a += dot(next[:], m.V[j][:])
		} else {
			a += scalarDot(next[:], m.V[j][:])
		}
		logits[j] = int8(clip(a>>m.OutShift, -128, 127))
	}
	return next, logits, nil
}
