package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"agent-ebpf-filter/internal/tinydecision"
)

type architectureProfile struct {
	SHA string `json:"sha256"`
	Coverage float64 `json:"coverage"`
	ParitySteps int `json:"parity_steps"`
	NS []float64 `json:"ns_per_op"`
	Allocs []int64 `json:"allocs_per_op"`
}

func readJSON(t *testing.T,path string,dst any) {
	t.Helper()
	b,err:=os.ReadFile(path)
	if err!=nil {t.Fatal(err)}
	if err=json.Unmarshal(b,dst);err!=nil {t.Fatal(err)}
}

var profileSink tinydecision.Logits

func TestArchitectureProfile(t *testing.T) {
	dir,traceDir,out:=os.Getenv("K24_SEARCH_DIR"),os.Getenv("K24_CAPTURE_DIR"),os.Getenv("K24_PROFILE_FILE")
	if dir=="" || traceDir=="" || out=="" {t.Skip("requires search/capture artifacts and output path")}
	if runtime.GOMAXPROCS(0)!=1 {t.Fatal("set GOMAXPROCS=1")}
	target:=os.Getenv("K24_PROFILE_TARGET")
	if target=="" {t.Fatal("missing target")}
	var search struct {Candidates []struct {ID,Kind,File,SHA256 string}}
	readJSON(t,filepath.Join(dir,"search.json"),&search)
	if len(search.Candidates)==0 {t.Fatal("empty search")}
	var cap struct {Source string; Sessions,Events,Dropped int; Runs []struct {Run string; Records int}}
	readJSON(t,filepath.Join(traceDir,"capture-summary.json"),&cap)
	if cap.Source!="actual Linux BPF LSM in isolated QEMU guest" || cap.Dropped!=0 || cap.Sessions!=len(cap.Runs) || cap.Sessions==0 {t.Fatal("invalid capture summary")}
	var snapshots [][]tinydecision.Snapshot
	var features [][]tinydecision.Features
	total:=0
	for _,run:=range cap.Runs {
		if filepath.Base(run.Run)!=run.Run || run.Run=="" {t.Fatal("invalid run name")}
		f,err:=os.Open(filepath.Join(traceDir,run.Run+".jsonl"))
		if err!=nil {t.Fatal(err)}
		var ss []tinydecision.Snapshot
		var xx []tinydecision.Features
		sc:=bufio.NewScanner(f)
		for sc.Scan(){
			s,e:=tinydecision.DecodeSnapshot(sc.Bytes())
			if e!=nil {t.Fatal(e)}
			x,e:=s.Observation.Encode()
			if e!=nil {t.Fatal(e)}
			ss=append(ss,s);xx=append(xx,x)
		}
		f.Close()
		if sc.Err()!=nil || len(ss)==0 || len(ss)!=run.Records {t.Fatal("invalid trace length",sc.Err())}
		snapshots=append(snapshots,ss);features=append(features,xx);total+=len(ss)
	}
	if total!=cap.Events {t.Fatal("capture count mismatch")}
	profiles:=map[string]architectureProfile{}
	for _,c:=range search.Candidates {
		t.Run(c.ID,func(t *testing.T){
			if filepath.Base(c.File)!=c.File || c.File=="" || filepath.Base(c.ID)!=c.ID {t.Fatal("bad candidate file")}
			p:=filepath.Join(dir,c.File)
			data,e:=os.ReadFile(p);if e!=nil {t.Fatal(e)}
			sum:=sha256.Sum256(data)
			hash:=hex.EncodeToString(sum[:])
			if hash!=c.SHA256 {t.Fatal("candidate digest mismatch")}
			rnn,tree,e:=load(p,c.Kind)
			if e!=nil {t.Fatal(e)}
			var parity struct {Cases []struct {X []tinydecision.Features;Y []tinydecision.Logits}}
			readJSON(t,filepath.Join(dir,c.ID+".parity.json"),&parity)
			steps:=0
			for _,run:=range parity.Cases{
				if len(run.X)==0 || len(run.X)!=len(run.Y){t.Fatal("invalid parity fixture")}
				var h tinydecision.State
				var hist tinydecision.HistoryState
				for i,x:=range run.X {
					var y tinydecision.Logits
					if rnn!=nil {
						before:=h
						h,y,e=rnn.Step(x,before)
						sh,sy,se:=rnn.StepScalar(x,before)
						if se!=nil || sh!=h || sy!=y {t.Fatal("scalar parity mismatch")}
					}else{hist,y,e=tree.Step(x,hist)}
					if e!=nil || y!=run.Y[i]{t.Fatalf("integer parity step %d: %v",i,e)}
					steps++
				}
			}
			if steps==0 {t.Fatal("empty parity")}
			scored:=0
			for _,run:=range snapshots{
				stream:=tinydecision.NewHistoryReplayStream(rnn,tree)
				for _,s:=range run {if stream.Observe(s).Status==tinydecision.ReplayScored{scored++}}
			}
			if scored!=total {t.Fatalf("capture replay coverage %d/%d",scored,total)}
			result:=architectureProfile{SHA:hash,Coverage:float64(scored)/float64(total),ParitySteps:steps}
			for rep:=0;rep<3;rep++ {
				b:=testing.Benchmark(func(b *testing.B){
					b.ReportAllocs()
					var h tinydecision.State
					var hist tinydecision.HistoryState
					var y tinydecision.Logits
					i,j:=0,0
					b.ResetTimer()
					for n:=0;n<b.N;n++ {
						if rnn!=nil {h,y,e=rnn.Step(features[i][j],h)}else{hist,y,e=tree.Step(features[i][j],hist)}
						if e!=nil {b.Fatal(e)}
						j++
						if j==len(features[i]){j=0;i=(i+1)%len(features);h=tinydecision.State{};hist=tinydecision.HistoryState{}}
					}
					b.StopTimer()
					profileSink=y
				})
				if b.N<=0 {t.Fatal("benchmark failed")}
				result.NS=append(result.NS,float64(b.T.Nanoseconds())/float64(b.N))
				result.Allocs=append(result.Allocs,b.AllocsPerOp())
			}
			profiles[c.ID]=result
			t.Logf("%s: parity=%d real=%d ns=%v allocs=%v",c.ID,steps,total,result.NS,result.Allocs)
		})
	}
	if t.Failed(){return}
	data,e:=json.MarshalIndent(map[string]any{"architecture":runtime.GOARCH,"target":target,"backend":tinydecision.Backend(),"events":total,"sessions":cap.Sessions,"candidates":profiles},"","  ")
	if e!=nil {t.Fatal(e)}
	if e=os.WriteFile(out,data,0600);e!=nil {t.Fatal(fmt.Errorf("write profile: %w",e))}
}
