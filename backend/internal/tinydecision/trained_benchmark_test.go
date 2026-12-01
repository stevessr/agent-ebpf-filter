package tinydecision

import (
	"encoding/json"
	"os"
	"testing"
)

// BenchmarkTrainedKernels evaluates both trained candidates over the same
// observed sequence, resetting state at each run boundary. This measures
// userspace model Step only, not collection, replay, hook or policy latency.
func BenchmarkTrainedKernels(b *testing.B) {
	rnnPath, treePath := os.Getenv("K24_PARITY_FILE"), os.Getenv("K26_PARITY_FILE")
	if rnnPath == "" || treePath == "" { b.Skip("requires both generated fixtures") }
	var rf struct { Model Model `json:"model"` }
	var tf struct {
		Model HistoryTreeModel `json:"model"`
		Cases []struct { X []Features `json:"x"` } `json:"cases"`
	}
	for _, src := range []struct { path string; dest any }{{rnnPath,&rf},{treePath,&tf}} {
		data,err:=os.ReadFile(src.path)
		if err!=nil {b.Fatal(err)}
		if err:=json.Unmarshal(data,src.dest);err!=nil {b.Fatal(err)}
	}
	rnn,err:=New(rf.Model)
	if err!=nil {b.Fatal(err)}
	tree,err:=NewHistoryTree(tf.Model)
	if err!=nil {b.Fatal(err)}
	if len(tf.Cases)==0 {b.Fatal("empty fixture")}
	for _,c:=range tf.Cases {if len(c.X)==0 {b.Fatal("empty trace")}}
	b.Logf("K24 backend: %s",Backend())
	b.Run("K24-native",func(b *testing.B){
		b.ReportAllocs()
		var h State
		var y Logits
		i,j:=0,0
		b.ResetTimer()
		for n:=0;n<b.N;n++ {
			h,y,err=rnn.Step(tf.Cases[i].X[j],h)
			if err!=nil {b.Fatal(err)}
			j++
			if j==len(tf.Cases[i].X) {j=0;i=(i+1)%len(tf.Cases);h=State{}}
		}
		b.StopTimer()
		logitsSink=y
	})
	b.Run("K24-scalar",func(b *testing.B){
		b.ReportAllocs()
		var h State
		var y Logits
		i,j:=0,0
		b.ResetTimer()
		for n:=0;n<b.N;n++ {
			h,y,err=rnn.StepScalar(tf.Cases[i].X[j],h)
			if err!=nil {b.Fatal(err)}
			j++
			if j==len(tf.Cases[i].X) {j=0;i=(i+1)%len(tf.Cases);h=State{}}
		}
		b.StopTimer()
		logitsSink=y
	})
	b.Run("K26-tree",func(b *testing.B){
		b.ReportAllocs()
		var h HistoryState
		var y Logits
		i,j:=0,0
		b.ResetTimer()
		for n:=0;n<b.N;n++ {
			h,y,err=tree.Step(tf.Cases[i].X[j],h)
			if err!=nil {b.Fatal(err)}
			j++
			if j==len(tf.Cases[i].X) {j=0;i=(i+1)%len(tf.Cases);h=HistoryState{}}
		}
		b.StopTimer()
		logitsSink=y
	})
}
