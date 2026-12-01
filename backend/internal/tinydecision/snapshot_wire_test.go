package tinydecision

import (
	"strings"
	"testing"
)

func TestSnapshotWire(t *testing.T) {
	s := Snapshot{Epoch: 1, Sequence: 1, MonotonicNS: 2, LeaseGeneration: 1, Start: true, Observation: Observation{Hook: 1, Read: true, SpawnBudget: 42}}
	b, err := EncodeSnapshot(s)
	if err != nil { t.Fatal(err) }
	got, err := DecodeSnapshot(b)
	if err != nil || got != s { t.Fatalf("%+v %v", got, err) }
	valid := string(b)
	for _, bad := range []string{
		strings.Replace(valid, `"hook":1,`, "", 1),
		strings.Replace(valid, `"hook":1`, `"hook":null`, 1),
		strings.Replace(valid, `"hook":1`, `"hook":1,"hook":2`, 1),
		strings.Replace(valid, `"hook":1`, `"hook":256`, 1),
		strings.Replace(valid, `"read":true`, `"read":1`, 1),
		strings.Replace(valid, `"hook":1`, `"hook":1,"path":"/tmp/x"`, 1),
		valid+"{}",
		strings.Repeat(" ",4097),
	} {
		if _, err := DecodeSnapshot([]byte(bad)); err == nil { t.Fatalf("accepted invalid input: %.120s", bad) }
	}
}
