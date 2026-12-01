package tinydecision

import "testing"

func TestReplayDiscontinuities(t *testing.T) {
	m := Model{}
	m.Alpha[0] = 128
	m.W[0][0] = 1
	m.W[0][24] = 1
	m.V[0][0] = 1
	k, err := New(m)
	if err != nil { t.Fatal(err) }
	leaf := []HistoryNode{{Feature: -1, Score: 7}}
	tree, err := NewHistoryTree(HistoryTreeModel{Heads: [][]HistoryNode{leaf, leaf, leaf, leaf}})
	if err != nil { t.Fatal(err) }
	r := NewReplayStream(k, tree)
	s := Snapshot{Epoch: 1, Sequence: 1, MonotonicNS: 10, LeaseGeneration: 1, Start: true, Observation: Observation{Hook: 0}}
	check := func(want ReplayStatus) {
		t.Helper()
		got := r.Observe(s)
		if got.Status != want || (got.Recurrent != nil) != (want == ReplayScored) || (got.Tree != nil) != (want == ReplayScored) {
			t.Fatalf("got %+v want %s", got, want)
		}
	}
	check(ReplayScored)
	s.Start, s.Sequence, s.MonotonicNS = false, 2, 11
	check(ReplayScored)
	s.Sequence = 4
	check(ReplayDiscontinuity)
	s.Sequence = 5
	check(ReplayIncomplete)
	s.Epoch, s.Sequence, s.Start, s.MonotonicNS = 2, 1, true, 12
	check(ReplayScored)
	s.Epoch = 1
	check(ReplayStale)
	s.Epoch, s.Sequence, s.Start = 2, 2, false
	check(ReplayScored)
	s.Sequence, s.LeaseGeneration = 3, 2
	check(ReplayDiscontinuity)
	s.Epoch, s.Sequence, s.Start = 3, 1, true
	s.Observation = Observation{Hook: 6}
	check(ReplayInvalid)
	s.Sequence, s.Start = 2, false
	s.Observation = Observation{Hook: 0}
	check(ReplayIncomplete)
	s.Epoch, s.Sequence, s.Start = 4, 1, false
	check(ReplayMissingStart)
	s.Start = true
	check(ReplayIncomplete)
	s.Epoch = 5
	check(ReplayScored)
	s.Sequence, s.Start, s.MonotonicNS = 2, false, 1
	check(ReplayDiscontinuity)
}

func TestReplayFreshBoundaryResetsState(t *testing.T) {
	m := Model{}
	m.Alpha[0], m.W[0][0], m.W[0][24], m.V[0][0] = 128, 1, 1, 1
	k, err := New(m)
	if err != nil { t.Fatal(err) }
	r := NewReplayStream(k, nil)
	s := Snapshot{Epoch: 1, Sequence: 1, MonotonicNS: 1, LeaseGeneration: 1, Start: true, Observation: Observation{Hook: 0}}
	first := r.Observe(s)
	s.Start, s.Sequence, s.Observation.Hook = false, 2, 3
	second := r.Observe(s)
	if first.Recurrent == nil || second.Recurrent == nil || (*second.Recurrent)[0] != 127 { t.Fatal("state not retained") }
	s.Epoch, s.Sequence, s.Start = 2, 1, true
	fresh := r.Observe(s)
	if fresh.Recurrent == nil || (*fresh.Recurrent)[0] != 0 { t.Fatal("state not reset") }
}

func TestReplayInvalidModel(t *testing.T) {
	k, _ := New(Model{})
	r := NewReplayStream(k, &HistoryTree{})
	out := r.Observe(Snapshot{Epoch: 1, Sequence: 1, MonotonicNS: 1, LeaseGeneration: 1, Start: true, Observation: Observation{Hook: 0}})
	if out.Status != ReplayModelUnavailable || out.Recurrent != nil || out.Tree != nil { t.Fatal(out) }
}

func TestReplayDuplicateAndOverflow(t *testing.T) {
	k, _ := New(Model{})
	r := NewReplayStream(k, nil)
	s := Snapshot{Epoch: 1, Sequence: 1, MonotonicNS: 1, LeaseGeneration: 1, Start: true}
	if r.Observe(s).Status != ReplayScored { t.Fatal("start") }
	if r.Observe(s).Status != ReplayDiscontinuity { t.Fatal("duplicate start") }
	r = NewReplayStream(k, nil)
	if r.Observe(s).Status != ReplayScored { t.Fatal("start") }
	r.sequence = ^uint64(0)
	s.Start, s.Sequence = false, 0
	if r.Observe(s).Status != ReplayDiscontinuity { t.Fatal("sequence wrap") }
}
