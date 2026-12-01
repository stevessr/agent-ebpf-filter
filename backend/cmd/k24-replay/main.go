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
	"strings"

	"agent-ebpf-filter/internal/tinydecision"
)

type recurrentWire struct {
	W [][]int8
	B []int32
	Alpha []int16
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

// checkJSON rejects ambiguous duplicate keys and null scalar/array elements
// before typed decoding. Candidate size is bounded before this check.
func checkJSON(d *json.Decoder, depth int) error {
	if depth > 8 { return errors.New("model nesting too deep") }
	t, err := d.Token()
	if err != nil { return err }
	if t == nil { return errors.New("null in candidate") }
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil { return err }
			k, ok := key.(string)
			if !ok { return errors.New("invalid model field") }
			k = strings.ToLower(k)
			if seen[k] { return errors.New("duplicate model field") }
			seen[k] = true
			if err := checkJSON(d, depth+1); err != nil { return err }
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') { return errors.New("invalid model object") }
	case json.Delim('['):
		for d.More() {
			if err := checkJSON(d, depth+1); err != nil { return err }
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') { return errors.New("invalid model array") }
	case json.Delim('}'), json.Delim(']'):
		return errors.New("invalid model delimiter")
	}
	return nil
}

func decodeStrict(data []byte, dest any) error {
	check := json.NewDecoder(bytes.NewReader(data))
	check.UseNumber()
	if err := checkJSON(check, 0); err != nil { return err }
	if _, err := check.Token(); err != io.EOF { return errors.New("trailing model data") }
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil { return err }
	if err := d.Decode(new(any)); err != io.EOF { return errors.New("trailing model data") }
	return nil
}

func load(path, kind string) (tinydecision.RecurrentScorer, tinydecision.HistoryScorer, error) {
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
		var w struct {
			Heads [][]struct {
				Feature *int8 `json:"feature"`
				Threshold *uint8 `json:"threshold"`
				Left *uint8 `json:"left"`
				Right *uint8 `json:"right"`
				Score *int8 `json:"score"`
			} `json:"heads"`
		}
		if err := decodeStrict(env.Model, &w); err != nil { return nil,nil,err }
		m := tinydecision.HistoryTreeModel{Heads: make([][]tinydecision.HistoryNode,len(w.Heads))}
		for i, nodes := range w.Heads {
			for _, n := range nodes {
				if n.Feature==nil || n.Threshold==nil || n.Left==nil || n.Right==nil || n.Score==nil { return nil,nil,errors.New("missing tree node field") }
				m.Heads[i]=append(m.Heads[i],tinydecision.HistoryNode{Feature:*n.Feature,Threshold:*n.Threshold,Left:*n.Left,Right:*n.Right,Score:*n.Score})
			}
		}
		k, err := tinydecision.NewHistoryTree(m)
		return nil,k,err
	case "compact":
		// Pointers distinguish missing scalar fields from legitimate zero.
		var w struct {
			Width *int `json:"width"`
			W [][]int8 `json:"W"`
			B []int32 `json:"B"`
			V [][]int8 `json:"V"`
			C []int32 `json:"C"`
			Shift *uint8 `json:"shift"`
			OutShift *uint8 `json:"out_shift"`
		}
		if err:=decodeStrict(env.Model,&w);err!=nil{return nil,nil,err}
		if w.Width==nil||w.Shift==nil||w.OutShift==nil||w.W==nil||w.B==nil||w.V==nil||w.C==nil{return nil,nil,errors.New("missing compact field")}
		k,err:=tinydecision.NewCompact(tinydecision.CompactModel{Width:*w.Width,W:w.W,B:w.B,V:w.V,C:w.C,Shift:*w.Shift,OutShift:*w.OutShift})
		if err!=nil{return nil,nil,err}
		return nil,k,nil
	case "matrix":
		var w struct {
			Width *int `json:"width"`
			W [][]int8
			B []int32
			Alpha []int16
			V [][]int8
			C []int32
			Shift *uint8 `json:"shift"`
			OutShift *uint8 `json:"out_shift"`
		}
		if err:=decodeStrict(env.Model,&w);err!=nil{return nil,nil,err}
		if w.Width==nil||w.Shift==nil||w.OutShift==nil{return nil,nil,errors.New("missing matrix field")}
		a:=make([]uint8,len(w.Alpha))
		for i,v:=range w.Alpha{if v<0||v>128{return nil,nil,errors.New("invalid matrix gate")};a[i]=uint8(v)}
		k,err:=tinydecision.NewMatrix(tinydecision.MatrixModel{Width:*w.Width,W:w.W,B:w.B,Alpha:a,V:w.V,C:w.C,Shift:*w.Shift,OutShift:*w.OutShift})
		if err!=nil{return nil,nil,err}
		return k,nil,nil
	case "recurrent":
		var w recurrentWire
		if err := decodeStrict(env.Model, &w); err != nil { return nil,nil,err }
		if len(w.W)!=16 || len(w.B)!=16 || len(w.Alpha)!=16 || len(w.V)!=4 || len(w.C)!=4 || w.Shift==nil || w.OutShift==nil { return nil,nil,errors.New("invalid recurrent model dimensions") }
		m := tinydecision.Model{Shift:*w.Shift,OutShift:*w.OutShift}
		for i, row := range w.W { if len(row)!=40 { return nil,nil,errors.New("invalid recurrent row") }; copy(m.W[i][:],row) }
		for i, row := range w.V { if len(row)!=16 { return nil,nil,errors.New("invalid output row") }; copy(m.V[i][:],row) }
		copy(m.B[:],w.B); copy(m.C[:],w.C)
		for i,a:=range w.Alpha { if a<0 || a>128 { return nil,nil,errors.New("invalid recurrent gate") }; m.Alpha[i]=uint8(a) }
		k,err:=tinydecision.New(m)
		return k,nil,err
	default:
		return nil,nil,errors.New("kind must be recurrent, matrix, tree or compact")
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
	kind:=flag.String("kind","","recurrent, matrix, tree or compact")
	model:=flag.String("model","","experimental candidate JSON")
	flag.Parse()
	if *model=="" || flag.NArg()!=0 {fmt.Fprintln(os.Stderr,"usage: k24-replay -kind recurrent|matrix|tree|compact -model candidate.json < snapshots.jsonl");os.Exit(2)}
	rnn,tree,err:=load(*model,*kind)
	if err==nil {err=run(os.Stdin,os.Stdout,tinydecision.NewHistoryReplayStream(rnn,tree))}
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
