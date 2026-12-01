// k24-replay evaluates one verified task stream using an experimental
// candidate. It is deliberately disconnected from production enforcement.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"agent-ebpf-filter/internal/tinydecision"
)

type recurrentWire struct {
	W [][]int8
	B []int32
	Alpha []uint8
	V [][]int8
	C []int32
	Shift *uint8
	OutShift *uint8
}

type envelope struct {
	ExperimentalOnly bool `json:"experimental_only"`
	Model json.RawMessage `json:"model"`
	Thresholds []int16 `json:"thresholds"`
}

func decodeStrict(data []byte, dest any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil { return err }
	if err := d.Decode(new(any)); err != io.EOF { return errors.New("trailing model data") }
	return nil
}

func load(path, kind string) (*tinydecision.Kernel, *tinydecision.HistoryTree, error) {
	f, err := os.Open(path)
	if err != nil { return nil, nil, err }
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil { return nil, nil, err }
	if len(data)>65536 { return nil,nil,errors.New("candidate exceeds 64 KiB") }
	var env envelope
	if err := decodeStrict(data, &env); err != nil { return nil,nil,err }
	if !env.ExperimentalOnly || len(env.Thresholds)!=4 { return nil,nil,errors.New("expected experimental candidate with four thresholds") }
	for _, t := range env.Thresholds { if t < -128 || t > 128 { return nil,nil,errors.New("threshold out of range") } }
	switch kind {
	case "tree":
		var m tinydecision.HistoryTreeModel
		if err := decodeStrict(env.Model, &m); err != nil { return nil,nil,err }
		k, err := tinydecision.NewHistoryTree(m)
		return nil,k,err
	case "recurrent":
		var w recurrentWire
		if err := decodeStrict(env.Model, &w); err != nil { return nil,nil,err }
		if len(w.W)!=16 || len(w.B)!=16 || len(w.Alpha)!=16 || len(w.V)!=4 || len(w.C)!=4 || w.Shift==nil || w.OutShift==nil { return nil,nil,errors.New("invalid recurrent model dimensions") }
		m := tinydecision.Model{Shift:*w.Shift,OutShift:*w.OutShift}
		for i, row := range w.W { if len(row)!=40 { return nil,nil,errors.New("invalid recurrent row") }; copy(m.W[i][:],row) }
		for i, row := range w.V { if len(row)!=16 { return nil,nil,errors.New("invalid output row") }; copy(m.V[i][:],row) }
		copy(m.B[:],w.B); copy(m.Alpha[:],w.Alpha); copy(m.C[:],w.C)
		k,err:=tinydecision.New(m)
		return k,nil,err
	default:
		return nil,nil,errors.New("kind must be recurrent or tree")
	}
}

func run(r io.Reader,w io.Writer,stream *tinydecision.ReplayStream) error {
	s:=bufio.NewScanner(r)
	s.Buffer(make([]byte,4096),4097)
	enc:=json.NewEncoder(w)
	line:=0
	for s.Scan() {
		line++
		snap,err:=tinydecision.DecodeSnapshot(s.Bytes())
		if err!=nil { return fmt.Errorf("line %d: invalid snapshot: %w",line,err) }
		if err:=enc.Encode(stream.Observe(snap));err!=nil{return err}
	}
	if err:=s.Err();err!=nil{return err}
	if line==0 {return errors.New("empty snapshot stream")}
	return nil
}

func main() {
	kind:=flag.String("kind","","recurrent or tree")
	model:=flag.String("model","","experimental candidate JSON")
	flag.Parse()
	if *model=="" || flag.NArg()!=0 {fmt.Fprintln(os.Stderr,"usage: k24-replay -kind recurrent|tree -model candidate.json < snapshots.jsonl");os.Exit(2)}
	rnn,tree,err:=load(*model,*kind)
	if err==nil {err=run(os.Stdin,os.Stdout,tinydecision.NewReplayStream(rnn,tree))}
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
