package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-ebpf-filter/internal/tinydecision"
)

func TestReplayCLI(t *testing.T) {
	k,err:=tinydecision.New(tinydecision.Model{})
	if err!=nil {t.Fatal(err)}
	s:=tinydecision.Snapshot{Epoch:1,Sequence:1,MonotonicNS:1,LeaseGeneration:1,Start:true}
	a,_:=tinydecision.EncodeSnapshot(s)
	s.Start=false;s.Sequence=3
	b,_:=tinydecision.EncodeSnapshot(s)
	var out bytes.Buffer
	if err:=run(strings.NewReader(string(a)+"\n"+string(b)+"\n"),&out,tinydecision.NewReplayStream(k,nil));err!=nil {t.Fatal(err)}
	if !strings.Contains(out.String(),`"status":"scored"`) || !strings.Contains(out.String(),`"status":"sequence_discontinuity"`) {t.Fatal(out.String())}
	if err:=run(strings.NewReader(string(a)+"\n{}\n"),&out,tinydecision.NewReplayStream(k,nil));err==nil {t.Fatal("malformed record not fatal")}
}

func TestCandidateShape(t *testing.T) {
	dir:=t.TempDir()
	p:=filepath.Join(dir,"candidate.json")
	m:=tinydecision.Model{}
	data,err:=json.Marshal(map[string]any{"experimental_only":true,"model":m,"thresholds":[]int{0,0,0,0}})
	if err!=nil {t.Fatal(err)}
	if err:=os.WriteFile(p,data,0600);err!=nil {t.Fatal(err)}
	if _,_,err:=load(p,"recurrent");err!=nil {t.Fatal(err)}
	if err:=os.WriteFile(p,[]byte(`{"experimental_only":true,"model":{"W":[]},"thresholds":[0,0,0,0]}`),0600);err!=nil {t.Fatal(err)}
	if _,_,err:=load(p,"recurrent");err==nil {t.Fatal("missing dimensions accepted")}
}

func TestMalformedCandidate(t *testing.T) {
	p := filepath.Join(t.TempDir(),"candidate.json")
	for _, data := range []string{
		`{"experimental_only":true,"experimental_only":true,"model":{},"thresholds":[0,0,0,0]}`,
		`{"experimental_only":true,"model":{},"thresholds":[0,0,null,0]}`,
		`{"experimental_only":true,"model":{"heads":[[{"feature":-1,"left":0,"right":0,"score":1}]]},"thresholds":[0,0,0,0]}`,
	} {
		if err := os.WriteFile(p,[]byte(data),0600); err!=nil {t.Fatal(err)}
		if _,_,err := load(p,"tree");err==nil { t.Fatal("accepted malformed candidate") }
	}
}
