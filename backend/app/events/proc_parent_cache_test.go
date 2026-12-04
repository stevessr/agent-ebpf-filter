package events

import (
	"os"
	"runtime"
	"testing"
	"time"

	"agent-ebpf-filter/pb"
)

func TestProcParentCachePositiveAndNegativeTTL(t *testing.T) {
	var now int64
	calls := 0
	parents := map[uint32]uint32{200: 100}
	cache := newProcParentCache(func(pid uint32) (uint32, bool) {
		calls++
		p, ok := parents[pid]
		return p, ok
	}, func() int64 { return now })

	// 1. Two lookups within positive TTL -> reader called once, same result.
	p, ok := cache.Lookup(200)
	if !ok || p != 100 || calls != 1 {
		t.Fatalf("first lookup = (%d, %v), calls=%d; want (100, true), 1", p, ok, calls)
	}
	now += int64(procParentPositiveTTL - time.Millisecond)
	p, ok = cache.Lookup(200)
	if !ok || p != 100 || calls != 1 {
		t.Fatalf("cached lookup = (%d, %v), calls=%d; want (100, true), 1", p, ok, calls)
	}

	// 2. Advance clock past positive TTL -> reader called again.
	now += int64(2 * time.Millisecond)
	parents[200] = 150
	p, ok = cache.Lookup(200)
	if !ok || p != 150 || calls != 2 {
		t.Fatalf("expired lookup = (%d, %v), calls=%d; want (150, true), 2", p, ok, calls)
	}

	// 3. Negative result expires after procParentNegativeTTL.
	p, ok = cache.Lookup(300)
	if ok || p != 0 || calls != 3 {
		t.Fatalf("negative lookup = (%d, %v), calls=%d; want (0, false), 3", p, ok, calls)
	}
	now += int64(procParentNegativeTTL - time.Millisecond)
	p, ok = cache.Lookup(300)
	if ok || p != 0 || calls != 3 {
		t.Fatalf("cached negative lookup = (%d, %v), calls=%d; want (0, false), 3", p, ok, calls)
	}
	now += int64(time.Millisecond)
	parents[300] = 1
	p, ok = cache.Lookup(300)
	if !ok || p != 1 || calls != 4 {
		t.Fatalf("expired negative lookup = (%d, %v), calls=%d; want (1, true), 4", p, ok, calls)
	}
}

func TestProcParentCacheInvalidateAndGenerationRace(t *testing.T) {
	var now int64
	calls := 0
	parents := map[uint32]uint32{400: 100}
	var cache *procParentCache
	invalidateDuringRead := false
	cache = newProcParentCache(func(pid uint32) (uint32, bool) {
		calls++
		if invalidateDuringRead {
			cache.Invalidate(pid)
		}
		p, ok := parents[pid]
		return p, ok
	}, func() int64 { return now })

	// 4. Invalidate forces a re-read.
	if p, ok := cache.Lookup(400); !ok || p != 100 || calls != 1 {
		t.Fatalf("initial lookup = (%d, %v), calls=%d", p, ok, calls)
	}
	parents[400] = 200
	cache.Invalidate(400)
	if p, ok := cache.Lookup(400); !ok || p != 200 || calls != 2 {
		t.Fatalf("post-invalidate lookup = (%d, %v), calls=%d; want (200, true), 2", p, ok, calls)
	}

	// 5. Generation race: Invalidate during read prevents storing stale value.
	invalidateDuringRead = true
	if p, ok := cache.Lookup(401); ok || p != 0 || calls != 3 {
		t.Fatalf("raced lookup = (%d, %v), calls=%d; want (0, false), 3", p, ok, calls)
	}
	invalidateDuringRead = false
	parents[401] = 123
	if p, ok := cache.Lookup(401); !ok || p != 123 || calls != 4 {
		t.Fatalf("lookup after raced read = (%d, %v), calls=%d; want (123, true), 4", p, ok, calls)
	}
}

func TestProcParentCacheBounding(t *testing.T) {
	var now int64
	cache := newProcParentCache(func(pid uint32) (uint32, bool) {
		return 1, true
	}, func() int64 { return now })

	// 6. Insert procParentCacheMaxEntries + 100 distinct PIDs -> bounded.
	for i := 0; i < procParentCacheMaxEntries+100; i++ {
		pid := uint32(10 + i)
		if p, ok := cache.Lookup(pid); !ok || p != 1 {
			t.Fatalf("Lookup(%d) = (%d, %v), want (1, true)", pid, p, ok)
		}
	}
	cache.mu.Lock()
	n := len(cache.entries)
	cache.mu.Unlock()
	if n > procParentCacheMaxEntries {
		t.Fatalf("cache size = %d, exceeds max %d", n, procParentCacheMaxEntries)
	}
}

func TestParseProcStatPPID(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		pid    uint32
		wantP  uint32
		wantOK bool
	}{
		{name: "normal", raw: "123 (bash) S 77 123 77 0 -1 4194304", pid: 123, wantP: 77, wantOK: true},
		{name: "comm_with_spaces_and_parens", raw: "123 (a) b) S 77 1 123", pid: 123, wantP: 77, wantOK: true},
		{name: "ppid_equals_pid", raw: "123 (self) S 123 123", pid: 123, wantP: 0, wantOK: false},
		{name: "ppid_zero", raw: "123 (kernel) S 0 0", pid: 123, wantP: 0, wantOK: false},
		{name: "missing_rparen", raw: "123 (bash S 77 123", pid: 123, wantP: 0, wantOK: false},
		{name: "no_digits", raw: "123 (bash) S abc 123", pid: 123, wantP: 0, wantOK: false},
		{name: "trailing_non_digit", raw: "123 (bash) S 77x 123", pid: 123, wantP: 0, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := parseProcStatPPID([]byte(tc.raw), tc.pid)
			if p != tc.wantP || ok != tc.wantOK {
				t.Fatalf("parseProcStatPPID(%q, %d) = (%d, %v), want (%d, %v)", tc.raw, tc.pid, p, ok, tc.wantP, tc.wantOK)
			}
		})
	}
}

func TestReadProcParentPIDLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("procfs test requires linux")
	}
	pid := uint32(os.Getpid())
	wantPPID := uint32(os.Getppid())
	p, ok := readProcParentPID(pid)
	if !ok || p != wantPPID {
		t.Fatalf("readProcParentPID(%d) = (%d, %v), want (%d, true)", pid, p, ok, wantPPID)
	}
	for _, invalid := range []uint32{0, 1} {
		if p, ok := readProcParentPID(invalid); ok || p != 0 {
			t.Fatalf("readProcParentPID(%d) = (%d, %v), want (0, false)", invalid, p, ok)
		}
	}
}

func TestEnrichEventContextInvalidatesProcParentCache(t *testing.T) {
	var now int64
	calls := 0
	parents := map[uint32]uint32{}

	oldCache := procParents
	procParents = newProcParentCache(func(pid uint32) (uint32, bool) {
		calls++
		p, ok := parents[pid]
		return p, ok
	}, func() int64 { return now })
	t.Cleanup(func() { procParents = oldCache })

	const childPID = uint32(9001)
	// Prime negative cache entry for childPID.
	if p, ok := procParents.Lookup(childPID); ok || p != 0 || calls != 1 {
		t.Fatalf("prime lookup = (%d, %v), calls=%d", p, ok, calls)
	}

	// process_fork with child_pid=9001 should invalidate childPID.
	parents[childPID] = 8000
	EnrichEventContext(&pb.Event{
		Pid:       8000,
		Type:      "process_fork",
		ExtraInfo: "child_pid=9001",
	})
	if p, ok := procParents.Lookup(childPID); !ok || p != 8000 || calls != 2 {
		t.Fatalf("post-fork lookup = (%d, %v), calls=%d; want (8000, true), 2", p, ok, calls)
	}

	// process_exit for childPID should also invalidate childPID.
	delete(parents, childPID)
	EnrichEventContext(&pb.Event{
		Pid:  childPID,
		Type: "process_exit",
	})
	if p, ok := procParents.Lookup(childPID); ok || p != 0 || calls != 3 {
		t.Fatalf("post-exit lookup = (%d, %v), calls=%d; want (0, false), 3", p, ok, calls)
	}
}
