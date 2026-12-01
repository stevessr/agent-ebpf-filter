package tinydecision

import "errors"

// HistoryState is an eight-byte, per-run experimental state. Reset to zero on
// an unknown/lost sequence or generation change; never clear IFC state.
type HistoryState struct {
	hooks           [5]uint8
	next, used, age uint8
}

// HistoryNode is five bytes of node payload, not a serialized wire ABI.
type HistoryNode struct {
	Feature   int8  `json:"feature"`
	Threshold uint8 `json:"threshold"`
	Left      uint8 `json:"left"`
	Right     uint8 `json:"right"`
	Score     int8  `json:"score"`
}

type HistoryTreeModel struct {
	Heads [][]HistoryNode `json:"heads"`
}

// HistoryTree owns a bounded validated copy of the offline candidate.
// It has no authorization authority and no production call sites.
type HistoryTree struct {
	heads [4][31]HistoryNode
	ready bool
}

func NewHistoryTree(m HistoryTreeModel) (*HistoryTree, error) {
	if len(m.Heads) != 4 {
		return nil, errors.New("expected four tree heads")
	}
	k := &HistoryTree{}
	for j, nodes := range m.Heads {
		if len(nodes) == 0 || len(nodes) > 31 {
			return nil, errors.New("invalid node count")
		}
		var seen [31]bool
		var visit func(int, int) bool
		visit = func(i, depth int) bool {
			if i >= len(nodes) || seen[i] || depth > 4 {
				return false
			}
			seen[i] = true
			n := nodes[i]
			if n.Feature == -1 {
				return n.Left == 0 && n.Right == 0
			}
			return n.Feature >= 0 && n.Feature < 26 && n.Threshold <= 127 && int(n.Left) > i && int(n.Right) > i && visit(int(n.Left), depth+1) && visit(int(n.Right), depth+1)
		}
		if !visit(0, 0) {
			return nil, errors.New("invalid tree topology or feature")
		}
		for i := range nodes {
			if !seen[i] {
				return nil, errors.New("unreachable node")
			}
		}
		copy(k.heads[j][:], nodes)
	}
	k.ready = true
	return k, nil
}

// Step evaluates the same K24 observation plus two causal history features:
// saturated events since the previous read, and current hook count in the
// inclusive last-five window. It does not read raw content or future events.
func (k *HistoryTree) Step(x Features, h HistoryState) (HistoryState, Logits, error) {
	var y Logits
	if k == nil || !k.ready {
		return h, y, errors.New("missing tree model")
	}
	h,f,err:=historyFeatures(x,h)
	if err!=nil{return h,y,err}
	for j := range y {
		i := uint8(0)
		for depth := 0; depth <= 4; depth++ {
			n := k.heads[j][i]
			if n.Feature == -1 {
				y[j] = n.Score
				break
			}
			if f[n.Feature] <= n.Threshold {
				i = n.Left
			} else {
				i = n.Right
			}
		}
	}
	return h, y, nil
}

// historyFeatures is shared by tree and compact feed-forward models.
func historyFeatures(x Features,h HistoryState)(HistoryState,[26]uint8,error){
	var f [26]uint8
	hook := -1
	for i, v := range x {
		if v > 127 {
			return h, f, errors.New("invalid feature")
		}
		if i < 8 && v != 0 {
			if v != 127 || hook >= 0 {
				return h, f, errors.New("invalid hook encoding")
			}
			hook = i
		}
	}
	if hook < 0 || (x[20] != 0 && x[20] != 127) || (x[20] != 0 && hook != 1 && hook != 2) {
		return h, f, errors.New("invalid hook or read intent")
	}
	copy(f[:], x[:])
	f[24] = h.age
	if h.age == 0 {
		f[24] = 127
	}
	h.hooks[h.next] = uint8(hook)
	h.next = (h.next + 1) % 5
	if h.used < 5 {
		h.used++
	}
	for i := uint8(0); i < h.used; i++ {
		if h.hooks[i] == uint8(hook) {
			f[25]++
		}
	}
	if x[20] != 0 {
		h.age = 1
	} else if h.age > 0 && h.age < 127 {
		h.age++
	}
	return h,f,nil
}

// HistoryScorer is an offline advisory model with bounded causal state.
type HistoryScorer interface {
	Step(Features,HistoryState)(HistoryState,Logits,error)
}
