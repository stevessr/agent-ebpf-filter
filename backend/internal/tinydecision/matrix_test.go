package tinydecision

import (
	"math/rand"
	"testing"
)

func TestMatrixWidths(t *testing.T){
	r:=rand.New(rand.NewSource(47))
	for _,n:=range []int{4,8,12,16}{
		m:=MatrixModel{Width:n,W:make([][]int8,n),B:make([]int32,n),Alpha:make([]uint8,n),V:make([][]int8,4),C:make([]int32,4),Shift:7,OutShift:5}
		var fixed Model;fixed.Shift=7;fixed.OutShift=5
		for i:=0;i<n;i++{
			m.W[i]=make([]int8,24+n)
			for j:=range m.W[i]{m.W[i][j]=int8(r.Intn(256)-128)}
			m.B[i]=int32(r.Intn(8193)-4096);m.Alpha[i]=uint8(r.Intn(129))
			copy(fixed.W[i][:],m.W[i]);fixed.B[i]=m.B[i];fixed.Alpha[i]=m.Alpha[i]
		}
		for i:=0;i<4;i++{
			m.V[i]=make([]int8,n)
			for j:=range m.V[i]{m.V[i][j]=int8(r.Intn(256)-128)}
			m.C[i]=int32(r.Intn(8193)-4096);copy(fixed.V[i][:],m.V[i]);fixed.C[i]=m.C[i]
		}
		k,e:=NewMatrix(m);if e!=nil{t.Fatal(e)}
		old,e:=New(fixed);if e!=nil{t.Fatal(e)}
		var h State
		for i:=0;i<2048;i++{
			var x Features;for j:=range x{x[j]=uint8(r.Intn(128))}
			a,y,e:=k.Step(x,h);b,z,se:=k.StepScalar(x,h);c,w,oe:=old.StepScalar(x,h)
			if e!=nil||se!=nil||oe!=nil||a!=b||a!=c||y!=z||y!=w{t.Fatalf("width %d step %d parity",n,i)}
			h=a
		}
		if a:=testing.AllocsPerRun(100,func(){_,_,_=k.Step(Features{},State{})});a!=0{t.Fatalf("width %d allocations %f",n,a)}
		m.W[0]=nil;if _,e:=NewMatrix(m);e==nil{t.Fatal("accepted malformed matrix")}
	}
}
