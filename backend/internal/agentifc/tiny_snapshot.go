package agentifc

import (
	"errors"
	"net/netip"

	"agent-ebpf-filter/internal/tinydecision"
)

// TinyPreHook is an explicit simulator-only snapshot adapter. It must be
// called before the corresponding simulator operation. It does not change
// the state machine, enable capture, or expose raw paths/endpoints.
type TinyPreHook struct {
	Hook uint8
	FileFlags uint32
	PermissionMask uint32
	// Destination is a caller-validated IP, not a hostname/target hint.
	Destination netip.Addr
}

// TinyPreHookObservation reads the actual current simulated task label.
// The caller supplies the pre-hook operation. Missing/untracked state is
// an error, not a zero label. Lease generation belongs to the envelope.
func (k *KernelIFCSimulator) TinyPreHookObservation(pid uint32, op TinyPreHook) (tinydecision.Observation, uint32, error) {
	lbl, ok := k.TaskLabel(pid)
	if !ok || lbl.Flags & IFCFlagTracked == 0 || lbl.Generation == 0 {
		return tinydecision.Observation{}, 0, errors.New("unknown tracked task or lease")
	}
	o := tinydecision.Observation{Hook: op.Hook, ConfTaint: lbl.ConfTaint, IntegTaint: lbl.IntegTaint, CapMask: lbl.CapMask, SpawnBudget: lbl.SpawnBudget}
	switch op.Hook {
	case 1:
		o.Read = (op.FileFlags & OpenWriteOnly) == 0
		o.Write = (op.FileFlags & (OpenWriteOnly | OpenReadWrite | OpenTrunc | OpenAppend)) != 0
	case 2:
		o.Read = op.PermissionMask & MayRead != 0
		o.Write = op.PermissionMask & MayWrite != 0
		if !o.Read && !o.Write { return tinydecision.Observation{}, 0, errors.New("no read/write hook intent") }
	case 6, 7:
		ip := op.Destination.Unmap()
		o.DestinationKnown = ip.IsValid() && !ip.IsUnspecified()
		o.NonLoopback = o.DestinationKnown && !ip.IsLoopback()
	}
	if _, err := o.Encode(); err != nil { return tinydecision.Observation{}, 0, err }
	return o, lbl.Generation, nil
}
