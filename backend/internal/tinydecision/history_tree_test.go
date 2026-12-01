package tinydecision

import (
	"encoding/json"
	"os"
	"testing"
	"unsafe"
)

func TestHistoryTreeParity(t *testing.T) {
	path := os.Getenv("K26_PARITY_FILE")
	if path == "" {
		t.Skip("set K26_PARITY_FILE")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Model HistoryTreeModel `json:"model"`
		Cases []struct {
			X []Features `json:"x"`
			Y []Logits   `json:"y"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	k, err := NewHistoryTree(f.Model)
	if err != nil {
		t.Fatal(err)
	}
	steps := 0
	for i, c := range f.Cases {
		if len(c.X) == 0 || len(c.X) != len(c.Y) {
			t.Fatalf("bad case %d", i)
		}
		var h HistoryState
		for j, x := range c.X {
			next, y, err := k.Step(x, h)
			if err != nil || y != c.Y[j] {
				t.Fatalf("case %d step %d: %v %v != %v", i, j, err, y, c.Y[j])
			}
			h = next
			steps++
		}
	}
	if steps == 0 {
		t.Fatal("empty fixture")
	}
	t.Logf("%d ordered steps, %d runs", steps, len(f.Cases))
	if a := testing.AllocsPerRun(100, func() { _, _, _ = k.Step(f.Cases[0].X[0], HistoryState{}) }); a != 0 {
		t.Fatalf("allocs %f", a)
	}
}

func TestHistoryTreeValidation(t *testing.T) {
	if unsafe.Sizeof(HistoryState{}) != 8 || unsafe.Sizeof(HistoryNode{}) != 5 {
		t.Fatal("payload size changed")
	}
	leaf := []HistoryNode{{Feature: -1, Score: 127}}
	m := HistoryTreeModel{Heads: [][]HistoryNode{leaf, leaf, leaf, leaf}}
	k, err := NewHistoryTree(m)
	if err != nil {
		t.Fatal(err)
	}
	var x Features
	if _, _, err = (&HistoryTree{}).Step(x, HistoryState{}); err == nil {
		t.Fatal("accepted uninitialized tree")
	}
	if _, _, err = k.Step(x, HistoryState{}); err == nil {
		t.Fatal("accepted missing hook")
	}
	x[0] = 127
	x[1] = 127
	if _, _, err = k.Step(x, HistoryState{}); err == nil {
		t.Fatal("accepted multiple hooks")
	}
	m.Heads[0] = []HistoryNode{{Feature: 24, Left: 1, Right: 1}, {Feature: -1}}
	if _, err = NewHistoryTree(m); err == nil {
		t.Fatal("accepted shared child")
	}
	m.Heads[0] = []HistoryNode{{Feature: 26, Left: 1, Right: 2}, {Feature: -1}, {Feature: -1}}
	if _, err = NewHistoryTree(m); err == nil {
		t.Fatal("accepted invalid feature")
	}
}
