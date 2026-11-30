package tinydecision

import "testing"

func TestK24Features(t *testing.T) {
	x, err := (Observation{Hook: 2, ConfTaint: 3, IntegTaint: 7, CapMask: 63, SpawnBudget: 500, Read: true}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range x {
		want := uint8(0)
		if i == 2 || (i >= 8 && i <= 20) {
			want = 127
		}
		if v != want {
			t.Fatalf("feature %d: got %d want %d", i, v, want)
		}
	}
	if _, err := (Observation{Hook: 6}).Encode(); err == nil {
		t.Fatal("unknown destination must abstain")
	}
	if _, err := (Observation{Hook: 0, Read: true}).Encode(); err == nil {
		t.Fatal("non-file intent accepted")
	}
}

func TestK24RecurrenceAndSignedShift(t *testing.T) {
	var m Model
	m.Alpha[0] = 64
	m.W[0][0] = 1
	m.V[0][0] = -1
	m.OutShift = 2
	k, err := New(m)
	if err != nil {
		t.Fatal(err)
	}
	var x Features
	x[0] = 127
	h, y, err := k.Step(x, State{})
	if err != nil || h[0] != 64 || y[0] != -16 {
		t.Fatalf("first step: %v %v %v", h, y, err)
	}
	h, y, err = k.Step(Features{}, h)
	if err != nil || h[0] != 32 || y[0] != -8 {
		t.Fatalf("second step: %v %v %v", h, y, err)
	}
	m.C[0] = -1
	m.OutShift = 1
	k, err = New(m)
	if err != nil {
		t.Fatal(err)
	}
	_, y, err = k.Step(Features{}, State{})
	if err != nil || y[0] != -1 {
		t.Fatalf("negative floor shift: %v %v", y, err)
	}
}

func TestK24Validation(t *testing.T) {
	if PayloadBytes != 802 {
		t.Fatalf("unexpected parameter payload %d", PayloadBytes)
	}
	var m Model
	m.Alpha[0] = 129
	if _, err := New(m); err == nil {
		t.Fatal("invalid gate accepted")
	}
	m.Alpha[0] = 128
	m.Shift = 16
	if _, err := New(m); err == nil {
		t.Fatal("invalid shift accepted")
	}
	m.Shift = 0
	m.C[0] = 1<<24 + 1
	if _, err := New(m); err == nil {
		t.Fatal("invalid bias accepted")
	}
	m.C[0] = 0
	k, err := New(m)
	if err != nil {
		t.Fatal(err)
	}
	var x Features
	x[0] = 128
	if _, _, err := k.Step(x, State{}); err == nil {
		t.Fatal("invalid feature accepted")
	}
}
