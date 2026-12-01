package tinydecision

// Snapshot is a content-free pre-hook record from one task instance.
// Epoch is a collector-assigned increasing counter, not a raw kernel
// generation ID. Sequence counts attempted observations within that epoch.
type Snapshot struct {
	Epoch uint64
	Sequence uint64
	MonotonicNS uint64
	LeaseGeneration uint32
	Start bool
	Observation Observation
}

// ReplayStatus is advisory only; never convert it to an enforcement verdict.
type ReplayStatus string

const (
	ReplayScored ReplayStatus = "scored"
	ReplayInvalid ReplayStatus = "invalid_snapshot"
	ReplayMissingStart ReplayStatus = "missing_start"
	ReplayDiscontinuity ReplayStatus = "sequence_discontinuity"
	ReplayStale ReplayStatus = "stale_epoch"
	ReplayIncomplete ReplayStatus = "incomplete_history"
	ReplayModelUnavailable ReplayStatus = "model_unavailable"
)

type ReplayResult struct {
	Epoch uint64 `json:"epoch"`
	Sequence uint64 `json:"sequence"`
	Status ReplayStatus `json:"status"`
	Recurrent *Logits `json:"recurrent,omitempty"`
	Tree *Logits `json:"tree,omitempty"`
	Compact *Logits `json:"compact,omitempty"`
}

// ReplayStream owns the state of exactly one task lifetime. Not concurrent.
// Callers must not interleave tasks; use one instance per verified identity.
// An epoch is recoverable only at an externally verified fresh zero-state
// boundary (not just a later sequence number or a new lease).
type ReplayStream struct {
	rnn RecurrentScorer
	tree HistoryScorer
	epoch, sequence, lastNS uint64
	lease uint32
	valid bool
	h State
	history HistoryState
}

func NewReplayStream(rnn *Kernel, tree *HistoryTree) *ReplayStream {
	var rec RecurrentScorer
	if rnn!=nil{rec=rnn}
	if tree==nil{return &ReplayStream{rnn:rec}}
	return NewHistoryReplayStream(rec,tree)
}

// NewHistoryReplayStream supports compact history models as well as trees.
// The HistoryScorer must be a validated non-nil model, or a nil interface.
func NewHistoryReplayStream(rnn RecurrentScorer,tree HistoryScorer)*ReplayStream{
	return &ReplayStream{rnn:rnn,tree:tree}
}

func (r *ReplayStream) invalidate() {
	r.valid = false
	r.h = State{}
	r.history = HistoryState{}
}

// Observe scores a valid contiguous observation or abstains without scores.
// After loss, never silently rebuild a recurrent state from partial history.
func (r *ReplayStream) Observe(s Snapshot) ReplayResult {
	out := ReplayResult{Epoch: s.Epoch, Sequence: s.Sequence}
	if r == nil || (r.rnn == nil && r.tree == nil) {
		out.Status = ReplayModelUnavailable
		return out
	}
	if s.Epoch < r.epoch {
		out.Status = ReplayStale
		return out
	}
	if s.Epoch == 0 {
		r.invalidate()
		out.Status = ReplayInvalid
		return out
	}
	if s.Epoch > r.epoch {
		// Even an invalid new epoch fences older observations. A caller
		// may recover only by proving another fresh epoch.
		previousNS := r.lastNS
		r.invalidate()
		r.epoch, r.sequence, r.lease = s.Epoch, 0, s.LeaseGeneration
		if !s.Start || s.Sequence != 1 || s.MonotonicNS == 0 || s.MonotonicNS < previousNS || s.LeaseGeneration == 0 {
			out.Status = ReplayMissingStart
			return out
		}
		r.valid = true
	} else if !r.valid {
		out.Status = ReplayIncomplete
		return out
	} else if s.Start || r.sequence == ^uint64(0) || s.Sequence != r.sequence+1 ||
		s.MonotonicNS < r.lastNS || s.MonotonicNS == 0 || s.LeaseGeneration != r.lease {
		r.invalidate()
		out.Status = ReplayDiscontinuity
		return out
	}
	x, err := s.Observation.Encode()
	if err != nil {
		r.invalidate()
		out.Status = ReplayInvalid
		return out
	}
	r.sequence, r.lastNS = s.Sequence, s.MonotonicNS
	if r.rnn != nil {
		h, y, err := r.rnn.Step(x, r.h)
		if err != nil {
			r.invalidate()
			out.Status = ReplayModelUnavailable
			return out
		}
		r.h, out.Recurrent = h, &y
	}
	if r.tree != nil {
		h, y, err := r.tree.Step(x, r.history)
		if err != nil {
			r.invalidate()
			out.Recurrent = nil
			out.Status = ReplayModelUnavailable
			return out
		}
		r.history=h
		if _,ok:=r.tree.(*CompactKernel);ok{out.Compact=&y}else{out.Tree=&y}
	}
	out.Status = ReplayScored
	return out
}
