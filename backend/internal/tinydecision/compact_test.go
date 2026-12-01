package tinydecision

import "testing"

func TestCompactKernel(t *testing.T){
	m:=CompactModel{Width:0,V:make([][]int8,4),C:make([]int32,4)}
	for i:=range m.V{m.V[i]=make([]int8,26)}
	m.V[0][24]=1;m.V[1][25]=1
	k,e:=NewCompact(m);if e!=nil{t.Fatal(e)}
	m.V[0][24]=0
	var h HistoryState
	x:=Features{1:127,20:127}
	h,y,e:=k.Step(x,h)
	if e!=nil||y[0]!=112||y[1]!=25{t.Fatalf("first %v %v",y,e)}
	x=Features{6:127,22:127,23:127}
	h,y,e=k.Step(x,h)
	if e!=nil||y[0]!=7||y[1]!=25{t.Fatalf("second %v %v",y,e)}
	_,y,e=k.Step(x,h)
	if e!=nil||y[0]!=14||y[1]!=50{t.Fatalf("third %v %v",y,e)}
	if a:=testing.AllocsPerRun(100,func(){_,_,_=k.Step(x,h)});a!=0{t.Fatalf("allocs %f",a)}
	if _,_,e=k.Step(Features{},h);e==nil{t.Fatal("invalid hook accepted")}
	m.Width=3;if _,e=NewCompact(m);e==nil{t.Fatal("invalid width accepted")}
}
func TestCompactHidden(t *testing.T){
	m:=CompactModel{Width:4,W:make([][]int8,4),B:make([]int32,4),V:make([][]int8,4),C:make([]int32,4),Shift:7,OutShift:5}
	for i:=range m.W{m.W[i]=make([]int8,26);m.V[i]=make([]int8,4)}
	m.W[0][0]=64;m.V[0][0]=64
	k,e:=NewCompact(m);if e!=nil{t.Fatal(e)}
	_,y,e:=k.Step(Features{0:127},HistoryState{})
	if e!=nil||y[0]!=126{t.Fatalf("%v %v",y,e)}
}
