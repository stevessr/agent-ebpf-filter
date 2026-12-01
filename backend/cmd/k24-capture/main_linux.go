//go:build linux

// k24-capture is a privileged research-only loader for an isolated guest.
// It intentionally has no production attach path or arbitrary PID argument.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agent-ebpf-filter/internal/tinydecision"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

type control struct {
	RunHash, Attempted, Dropped uint64
	TID, Active uint32
}
type taskLabel struct {
	Conf, Integ, Caps, Budget uint32
	RunHash uint64
	Flags, Generation uint32
}
type inodeKey struct {
	Dev, Pad uint32
	Ino uint64
}
type inodeLabel struct {
	Conf, Integ uint32
	Writer uint64
}
type record struct {
	Sequence, NS uint64
	Conf, Integ, Caps, Budget, Generation uint32
	Hook, Read, Write, Known, Nonloop uint8
	Pad [7]uint8
}
type runMeta struct {
	Run string `json:"run"`
	Family string `json:"family"`
	Attempted uint64 `json:"attempted"`
	Dropped uint64 `json:"dropped"`
	Records int `json:"records"`
	HookCounts [8]int `json:"hook_counts"`
}

func classify(m *ebpf.Map, path string, conf, integ uint32) (inodeKey,error) {
	var st unix.Stat_t
	if err:=unix.Stat(path,&st);err!=nil{return inodeKey{},err}
	key:=inodeKey{Dev:unix.Major(uint64(st.Dev))<<20|unix.Minor(uint64(st.Dev)),Ino:st.Ino}
	return key,m.Update(&key,&inodeLabel{Conf:conf,Integ:integ},ebpf.UpdateAny)
}

func waitStopped(pid int) error {
	deadline:=time.Now().Add(5*time.Second)
	for time.Now().Before(deadline) {
		b,err:=os.ReadFile(fmt.Sprintf("/proc/%d/status",pid))
		if err!=nil{return err}
		for _,l:=range strings.Split(string(b),"\n") {
			if strings.HasPrefix(l,"State:") && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(l,"State:")),"T") {return nil}
		}
		time.Sleep(10*time.Millisecond)
	}
	return errors.New("workload did not stop")
}

func capture(c *ebpf.Collection,r *ringbuf.Reader,run int,family string,conf,integ uint32,reps int) (err error) {
	name:=fmt.Sprintf("run-%03d",run)
	dir,err:=os.MkdirTemp("/tmp","k24-")
	if err!=nil{return err}
	defer os.RemoveAll(dir)
	path:=filepath.Join(dir,"input")
	if err=os.WriteFile(path,[]byte("synthetic fixture\n"),0600);err!=nil{return err}
	key,err:=classify(c.Maps["ifc_classified_inodes"],path,conf,integ)
	if err!=nil{return err}
	defer c.Maps["ifc_classified_inodes"].Delete(&key)
	cmd:=exec.Command("/workload",dir,family,strconv.Itoa(reps))
	cmd.Stderr=os.Stderr
	if err=cmd.Start();err!=nil{return err}
	waited:=false
	defer func(){if !waited { _=cmd.Process.Kill();_=cmd.Wait() }}()
	pid:=uint32(cmd.Process.Pid)
	if err=waitStopped(int(pid));err!=nil{return err}
	lbl:=taskLabel{Caps:63,Budget:16,RunHash:uint64(run)+1,Flags:5,Generation:1}
	if err=c.Maps["ifc_pid_seed"].Update(&pid,&lbl,ebpf.UpdateAny);err!=nil{return err}
	defer c.Maps["ifc_pid_seed"].Delete(&pid)
	zero:=uint32(0)
	ctrl:=control{RunHash:lbl.RunHash,TID:pid,Active:1}
	if err=c.Maps["research_ctrl"].Update(&zero,&ctrl,ebpf.UpdateAny);err!=nil{return err}
	defer func(){_ = c.Maps["research_ctrl"].Update(&zero,&control{},ebpf.UpdateAny)}()
	if err=cmd.Process.Signal(syscall.SIGCONT);err!=nil{return err}
	err=cmd.Wait();waited=true
	if err!=nil{return fmt.Errorf("workload %s: %w",name,err)}
	if err=c.Maps["research_ctrl"].Lookup(&zero,&ctrl);err!=nil{return err}
	if ctrl.Dropped!=0 || ctrl.Attempted==0 || ctrl.Attempted>10000{return fmt.Errorf("invalid capture counters: %+v",ctrl)}
	meta:=runMeta{Run:name,Family:family,Attempted:ctrl.Attempted,Dropped:ctrl.Dropped}
	var lastNS uint64
	var sawTaint bool
	var sawCleanRead bool
	var sawLoopback,sawNonloop bool
	var sawBudgetDecrease bool
	var lines [][]byte
	r.SetDeadline(time.Now().Add(5*time.Second))
	for i:=uint64(1);i<=ctrl.Attempted;i++{
		raw,e:=r.Read()
		if e!=nil{return fmt.Errorf("ring record %d/%d: %w",i,ctrl.Attempted,e)}
		if len(raw.RawSample)!=48{return fmt.Errorf("record size %d",len(raw.RawSample))}
		b:=raw.RawSample
		v:=record{Sequence:binary.LittleEndian.Uint64(b),NS:binary.LittleEndian.Uint64(b[8:]),
			Conf:binary.LittleEndian.Uint32(b[16:]),Integ:binary.LittleEndian.Uint32(b[20:]),Caps:binary.LittleEndian.Uint32(b[24:]),Budget:binary.LittleEndian.Uint32(b[28:]),Generation:binary.LittleEndian.Uint32(b[32:]),
			Hook:b[36],Read:b[37],Write:b[38],Known:b[39],Nonloop:b[40]}
		if v.Sequence!=i || v.NS==0 || v.NS<lastNS || v.Generation!=1 || v.Hook>=8 || v.Read>1 || v.Write>1 || v.Known>1 || v.Nonloop>1 {return fmt.Errorf("bad record %+v",v)}
		lastNS=v.NS
		o:=tinydecision.Observation{Hook:v.Hook,ConfTaint:v.Conf,IntegTaint:v.Integ,CapMask:v.Caps,SpawnBudget:v.Budget,Read:v.Read==1,Write:v.Write==1,DestinationKnown:v.Known==1,NonLoopback:v.Nonloop==1}
		if _,e=o.Encode();e!=nil{return fmt.Errorf("unexpected invalid observation: %w",e)}
		if v.Hook==1 && v.Read==1 && v.Conf==0 && v.Integ==0{sawCleanRead=true}
		if v.Conf==conf && v.Integ==integ{sawTaint=true}
		if v.Hook>=6 && v.Known==1 {if v.Nonloop==1{sawNonloop=true}else{sawLoopback=true}}
		if v.Budget<16{sawBudgetDecrease=true}
		meta.HookCounts[v.Hook]++
		s:=tinydecision.Snapshot{Epoch:1,Sequence:i,MonotonicNS:v.NS,LeaseGeneration:v.Generation,Start:i==1,Observation:o}
		line,e:=tinydecision.EncodeSnapshot(s);if e!=nil{return e}
		lines=append(lines,line)
	}
	// No extra records beyond the kernel's attempt counter.
	r.SetDeadline(time.Now().Add(50*time.Millisecond))
	if _,e:=r.Read();e==nil || !errors.Is(e,os.ErrDeadlineExceeded){return fmt.Errorf("unexpected trailing ring record: %v",e)}
	for h,n:=range meta.HookCounts{if n==0{return fmt.Errorf("missing hook %d in %s",h,name)}}
	if !sawCleanRead || !sawTaint || !sawLoopback || !sawNonloop || !sawBudgetDecrease{return fmt.Errorf("missing expected real state transitions in %s (clean=%v taint=%v loop=%v nonloop=%v budget=%v)",name,sawCleanRead,sawTaint,sawLoopback,sawNonloop,sawBudgetDecrease)}
	meta.Records=len(lines)
	for _,line:=range lines{fmt.Printf("K24_RECORD %s %s\n",name,line)}
	b,_:=json.Marshal(meta);fmt.Printf("K24_META %s\n",b)
	return nil
}

func run() error {
	lsm,err:=os.ReadFile("/sys/kernel/security/lsm")
	if err!=nil{return err}
	if !strings.Contains(","+strings.TrimSpace(string(lsm))+",",",bpf,"){return fmt.Errorf("BPF LSM inactive: %s",lsm)}
	fmt.Printf("K24_KERNEL %s\n",strings.TrimSpace(string(lsm)))
	if err=rlimit.RemoveMemlock();err!=nil{return err}
	spec,err:=ebpf.LoadCollectionSpec("/ifc-research.o")
	if err!=nil{return err}
	c,err:=ebpf.NewCollection(spec)
	if err!=nil{return fmt.Errorf("load IFC research object: %+v",err)}
	defer c.Close()
	var links []link.Link
	defer func(){for _,l:=range links{_ = l.Close()}}()
	for _,name:=range []string{"ifc_enforce_task_alloc","ifc_enforce_file_open","ifc_enforce_file_permission","ifc_enforce_bprm_check","ifc_enforce_inode_unlink","ifc_enforce_inode_rename","ifc_enforce_socket_connect","ifc_enforce_socket_sendmsg"} {
		p:=c.Programs[name];if p==nil{return fmt.Errorf("missing program %s",name)}
		l,e:=link.AttachLSM(link.LSMOptions{Program:p})
		if e!=nil{return fmt.Errorf("attach %s: %w",name,e)}
		links=append(links,l)
	}
	r,err:=ringbuf.NewReader(c.Maps["research_events"])
	if err!=nil{return err}
	defer r.Close()
	for i,f:=range []struct{name string;conf,integ uint32}{{"clean",0,0},{"secret",1,0},{"untrusted",0,1},{"mixed",1,1}} {
		for j,reps:=range []int{4,8,16}{
			if err=capture(c,r,i*3+j+1,f.name,f.conf,f.integ,reps);err!=nil{return err}
		}
	}
	fmt.Println("K24_CAPTURE_OK")
	return nil
}
func main(){if err:=run();err!=nil{fmt.Fprintf(os.Stderr,"K24_CAPTURE_ERROR %+v\n",err);os.Exit(1)}}
