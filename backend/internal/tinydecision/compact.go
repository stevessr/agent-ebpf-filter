package tinydecision

import "errors"

// CompactModel uses a genuinely smaller affine or clipped-ReLU network.
// Width=0 is a single 26->4 affine layer. Even widths 2..32 are 26->width->4.
// Each row is exactly its active dimension; no padded recurrent weights.
type CompactModel struct {
	Width int `json:"width"`
	W [][]int8 `json:"W"`
	B []int32 `json:"B"`
	V [][]int8 `json:"V"`
	C []int32 `json:"C"`
	Shift uint8 `json:"shift"`
	OutShift uint8 `json:"out_shift"`
}

type CompactKernel struct {
	m CompactModel
}

func NewCompact(m CompactModel)(*CompactKernel,error){
	if m.Width<0 || m.Width>32 || (m.Width!=0 && m.Width%2!=0){return nil,errors.New("invalid compact width")}
	if m.Shift>15 || m.OutShift>15{return nil,errors.New("invalid shift")}
	if len(m.W)!=m.Width || len(m.B)!=m.Width || len(m.V)!=4 || len(m.C)!=4{return nil,errors.New("invalid compact dimensions")}
	input:=m.Width
	if input==0{input=26}
	check:=func(rows [][]int8,bias []int32,n int)bool{
		for i,row:=range rows{if len(row)!=n || bias[i]< -(1<<24) || bias[i]>1<<24{return false}}
		return true
	}
	if !check(m.W,m.B,26)||!check(m.V,m.C,input){return nil,errors.New("invalid compact rows")}
	copyRows:=func(rows [][]int8)[][]int8{
		out:=make([][]int8,len(rows))
		for i,row:=range rows{out[i]=append([]int8(nil),row...)}
		return out
	}
	m.W=copyRows(m.W);m.V=copyRows(m.V)
	m.B=append([]int32(nil),m.B...);m.C=append([]int32(nil),m.C...)
	return &CompactKernel{m:m},nil
}

// Step shares the exact causal history extraction with K26 tree. Age is
// clipped at 16 then multiplied by 7; count is multiplied by 25. These
// fixed scales preserve integer range and are part of this model contract.
func(k *CompactKernel)Step(x Features,h HistoryState)(HistoryState,Logits,error){
	var y Logits
	if k==nil || len(k.m.V)!=4{return h,y,errors.New("missing compact model")}
	h,f,err:=historyFeatures(x,h)
	if err!=nil{return h,y,err}
	if f[24]>16{f[24]=16}
	f[24]*=7;f[25]*=25
	input:=f[:]
	var hidden [32]uint8
	if k.m.Width!=0{
		for i:=0;i<k.m.Width;i++{
			a:=k.m.B[i]+dot(input,k.m.W[i])
			hidden[i]=uint8(clip(a>>k.m.Shift,0,127))
		}
		input=hidden[:k.m.Width]
	}
	for i:=range y{y[i]=int8(clip((k.m.C[i]+dot(input,k.m.V[i]))>>k.m.OutShift,-128,127))}
	return h,y,nil
}
