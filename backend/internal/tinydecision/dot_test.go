package tinydecision

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestDotParity(t *testing.T) {
	r := rand.New(rand.NewSource(12))
	t.Log(Backend())
	for n := 0; n <= 64; n++ {
		for trial := 0; trial < 128; trial++ {
			x := make([]uint8, n+1)[1:]
			w := make([]int8, n+3)[3:]
			for i := range x {
				x[i] = uint8(r.Intn(128))
				w[i] = int8(r.Intn(256) - 128)
			}
			if got, want := dot(x, w), scalarDot(x, w); got != want {
				t.Fatalf("%d: %d != %d", n, got, want)
			}
		}
	}
}

func randomModel(r *rand.Rand) Model {
	var m Model
	m.Shift, m.OutShift = 7, 7
	for j := range m.W {
		for i := range m.W[j] {
			m.W[j][i] = int8(r.Intn(256) - 128)
		}
		m.B[j] = int32(r.Intn(8192) - 4096)
		m.Alpha[j] = uint8(r.Intn(129))
	}
	for j := range m.V {
		for i := range m.V[j] {
			m.V[j][i] = int8(r.Intn(256) - 128)
		}
		m.C[j] = int32(r.Intn(8192) - 4096)
	}
	return m
}

func TestStepBackendParity(t *testing.T) {
	r := rand.New(rand.NewSource(19))
	for trial := 0; trial < 128; trial++ {
		k, err := New(randomModel(r))
		if err != nil {
			t.Fatal(err)
		}
		var h State
		for i := range h {
			h[i] = uint8(r.Intn(128))
		}
		for event := 0; event < 64; event++ {
			var x Features
			for i := range x {
				x[i] = uint8(r.Intn(128))
			}
			wantH, wantY, err := k.StepScalar(x, h)
			if err != nil {
				t.Fatal(err)
			}
			gotH, gotY, err := k.Step(x, h)
			if err != nil || gotH != wantH || gotY != wantY {
				t.Fatalf("model %d event %d parity: %v", trial, event, err)
			}
			h = gotH
		}
	}
}

var sink int32
var stateSink State
var logitsSink Logits

func BenchmarkDot(b *testing.B) {
	for _, n := range []int{16, 40, 128} {
		x := make([]uint8, n)
		w := make([]int8, n)
		for i := range x {
			x[i] = uint8(i % 128)
			w[i] = int8(i - 64)
		}
		b.Run(fmt.Sprintf("%d/native", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				sink = dot(x, w)
			}
		})
		b.Run(fmt.Sprintf("%d/scalar", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				sink = scalarDot(x, w)
			}
		})
	}
}

func BenchmarkStep(b *testing.B) {
	k, err := New(randomModel(rand.New(rand.NewSource(19))))
	if err != nil {
		b.Fatal(err)
	}
	var x Features
	for i := range x {
		x[i] = uint8(i * 5)
	}
	b.Run("native", func(b *testing.B) {
		b.ReportAllocs()
		var h State
		for i := 0; i < b.N; i++ {
			h, logitsSink, _ = k.Step(x, h)
		}
		stateSink = h
	})
	b.Run("scalar", func(b *testing.B) {
		b.ReportAllocs()
		var h State
		for i := 0; i < b.N; i++ {
			h, logitsSink, _ = k.StepScalar(x, h)
		}
		stateSink = h
	})
}
