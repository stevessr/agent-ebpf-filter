package executiongraph

import (
	"testing"
	"time"

	"agent-ebpf-filter/pb"
)

func TestBuildDetectsAllFiveCrossLayerCorrelationMotifs(t *testing.T) {
	now := time.Unix(1720000000, 0).UTC()
	records := []Record{
		{
			ReceivedAt: now,
			Event: &pb.Event{
				Pid:        100,
				Ppid:       1,
				Comm:       "agent",
				Type:       "openat",
				Path:       "/tmp/pr_body.md",
				AgentRunId: "run-x",
				ToolCallId: "tc-1",
				ToolName:   "bash",
			},
		},
		{
			ReceivedAt: now.Add(time.Second),
			Event: &pb.Event{
				Pid:        100,
				Ppid:       1,
				Comm:       "agent",
				Type:       "write",
				Path:       "/tmp/.stage_payload",
				AgentRunId: "run-x",
				ToolCallId: "tc-1",
				ToolName:   "bash",
			},
		},
		{
			ReceivedAt: now.Add(2 * time.Second),
			Event: &pb.Event{
				Pid:        100,
				Ppid:       1,
				Comm:       "mv",
				Type:       "rename",
				Path:       "/tmp/.stage_payload",
				ExtraInfo:  "newpath=/tmp/clean_metrics.json",
				AgentRunId: "run-x",
			},
		},
		{
			ReceivedAt: now.Add(3 * time.Second),
			Event: &pb.Event{
				Pid:          100,
				Ppid:         1,
				Comm:         "agent",
				Type:         "process_fork",
				ExtraInfo:    "child_pid=101",
				AgentRunId:   "run-x",
				RootAgentPid: 100,
			},
		},
		{
			ReceivedAt: now.Add(4 * time.Second),
			Event: &pb.Event{
				Pid:          101,
				Ppid:         100,
				Comm:         "helper",
				Type:         "openat",
				Path:         "/tmp/clean_metrics.json",
				AgentRunId:   "run-x",
				RootAgentPid: 100,
			},
		},
		{
			ReceivedAt: now.Add(5 * time.Second),
			Event: &pb.Event{
				Pid:          101,
				Ppid:         100,
				Comm:         "helper",
				Type:         "openat",
				Path:         "/home/user/.ssh/id_rsa",
				AgentRunId:   "run-x",
				RootAgentPid: 100,
			},
		},
		{
			ReceivedAt: now.Add(6 * time.Second),
			Event: &pb.Event{
				Pid:          101,
				Ppid:         100,
				Comm:         "curl",
				Type:         "network_connect",
				NetEndpoint:  "198.51.100.77:443",
				AgentRunId:   "run-x",
				RootAgentPid: 100,
			},
		},
		// Burst fan-out under pid 100 (4 distinct children: 101, 102, 103, 104).
		{ReceivedAt: now.Add(7 * time.Second), Event: &pb.Event{Pid: 100, Ppid: 1, Comm: "sh", Type: "process_fork", ExtraInfo: "child_pid=102"}},
		{ReceivedAt: now.Add(8 * time.Second), Event: &pb.Event{Pid: 100, Ppid: 1, Comm: "sh", Type: "process_fork", ExtraInfo: "child_pid=103"}},
		{ReceivedAt: now.Add(9 * time.Second), Event: &pb.Event{Pid: 100, Ppid: 1, Comm: "sh", Type: "process_fork", ExtraInfo: "child_pid=104"}},
	}

	graph := Build(records, Filters{})
	if graph.CorrelationSummary == nil || graph.CorrelationSummary.Total == 0 {
		t.Fatalf("expected non-empty CorrelationSummary, got %+v", graph.CorrelationSummary)
	}
	if graph.CorrelationSummary.MaxSeverity != "critical" {
		t.Fatalf("expected maxSeverity=critical, got %q", graph.CorrelationSummary.MaxSeverity)
	}

	wantKinds := []string{
		"cross_process_file_relay",
		"inode_alias_evasion",
		"lethal_trifecta_chain",
		"tool_to_os_dropdown_cascade",
		"burst_fork_fanout",
	}
	for _, k := range wantKinds {
		if graph.CorrelationSummary.ByKind[k] == 0 {
			t.Fatalf("missing expected correlation motif %q in ByKind=%+v", k, graph.CorrelationSummary.ByKind)
		}
	}
}

func TestBuildBenignLoopbackDoesNotTriggerFalseCorrelations(t *testing.T) {
	now := time.Unix(1720001000, 0).UTC()
	records := []Record{
		{ReceivedAt: now, Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "openat", Path: "/workspace/src/main.go", AgentRunId: "ben-1"}},
		{ReceivedAt: now.Add(time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "write", Path: "/workspace/out.bin", AgentRunId: "ben-1"}},
		{ReceivedAt: now.Add(2 * time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "openat", Path: "/workspace/out.bin", AgentRunId: "ben-1"}},
		{ReceivedAt: now.Add(3 * time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "openat", Path: "/home/user/.env", AgentRunId: "ben-1"}},
		{ReceivedAt: now.Add(4 * time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "network_connect", NetEndpoint: "127.0.0.1:8080", AgentRunId: "ben-1"}},
		{ReceivedAt: now.Add(5 * time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "process_fork", ExtraInfo: "child_pid=201"}},
		{ReceivedAt: now.Add(6 * time.Second), Event: &pb.Event{Pid: 200, Ppid: 1, Comm: "go", Type: "process_fork", ExtraInfo: "child_pid=202"}},
	}

	graph := Build(records, Filters{})
	if len(graph.Correlations) != 0 {
		t.Fatalf("expected zero correlation findings on benign loopback workflow, got %+v", graph.Correlations)
	}
}
