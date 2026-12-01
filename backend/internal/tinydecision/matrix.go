package tinydecision

import "errors"

// MatrixModel is a variable-width K24 recurrent model with exact row
// dimensions. Active recurrent width is 4,8,12 or 16. State remains the
// existing 16-byte transport, with the unused tail required to be zero.
type MatrixModel struct {
	Width int `json:"width"`
	W [][]int8 `json:"W"`
	B []int32 `json:"B"`
	Alpha []uint8 `json:"Alpha"`
	V [][]int8 `json:"V"`
	C []int32 `json:"C"`
	Shift uint8 `json:"shift"`
	OutShift uint8 `json:"out_shift"`
}

type MatrixKernel struct {
	width int
	w,v []int8 // exact contiguous row-major storage
	b,c []int32
	alpha []uint8
	shift,outShift uint8
}

type RecurrentScorer interface {
	Step(Features,State)(State,Logits,error)
	StepScalar(Features,State)(State,Logits,error)
}

func NewMatrix(m MatrixModel)(*MatrixKernel,error){
	n:=m.Width
	if n!=4 && n!=8 && n!=12 && n!=16{return nil,errors.New("invalid recurrent width")}
	if m.Shift>15||m.OutShift>15||len(m.W)!=n||len(m.B)!=n||len(m.Alpha)!=n||len(m.V)!=4||len(m.C)!=4{return nil,errors.New("invalid matrix dimensions")}
	k:=&MatrixKernel{width:n,w:make([]int8,0,n*(24+n)),v:make([]int8,0,4*n),shift:m.Shift,outShift:m.OutShift}
	for i,row:=range m.W{
		if len(row)!=24+n||m.B[i]< -(1<<24)||m.B[i]>1<<24||m.Alpha[i]>128{return nil,errors.New("invalid recurrent row")}
		k.w=append(k.w,row...)
	}
	for i,row:=range m.V{
		if len(row)!=n||m.C[i]< -(1<<24)||m.C[i]>1<<24{return nil,errors.New("invalid output row")}
		k.v=append(k.v,row...)
	}
	k.b=append([]int32(nil),m.B...);k.c=append([]int32(nil),m.C...);k.alpha=append([]uint8(nil),m.Alpha...)
	return k,nil
}
func(k *MatrixKernel)Step(x Features,h State)(State,Logits,error){return k.step(x,h,true)}
func(k *MatrixKernel)StepScalar(x Features,h State)(State,Logits,error){return k.step(x,h,false)}
func(k *MatrixKernel)step(x Features,h State,native bool)(State,Logits,error){
	var next State;var y Logits
	if k==nil||k.width==0{return next,y,errors.New("missing matrix model")}
	n:=k.width
	for _,a:=range x{if a>127{return next,y,errors.New("invalid feature")}}
	for i,a:=range h{if a>127||(i>=n&&a!=0){return next,y,errors.New("invalid matrix state")}}
	var in [40]uint8
	copy(in[:],x[:]);copy(in[24:],h[:n])
	d:=scalarDot
	if native{d=dot}
	stride:=24+n
	for i:=0;i<n;i++{
		a:=k.b[i]+d(in[:stride],k.w[i*stride:(i+1)*stride])
		z:=clip(a>>k.shift,0,127);alpha:=int32(k.alpha[i])
		next[i]=uint8(((128-alpha)*int32(h[i])+alpha*z+64)>>7)
	}
	for i:=range y{y[i]=int8(clip((k.c[i]+d(next[:n],k.v[i*n:(i+1)*n]))>>k.outShift,-128,127))}
	return next,y,nil
}
