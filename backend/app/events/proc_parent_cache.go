package events

import (
	"sync"
	"time"
)

const (
	procParentPositiveTTL     = 500 * time.Millisecond
	procParentNegativeTTL     = 200 * time.Millisecond
	procParentCacheMaxEntries = 16384
)

type procParentEntry struct {
	parent  uint32
	ok      bool
	expires int64
}

// procParentCache is a bounded, short-TTL cache of /proc/<pid>/stat parent PID
// lookups. Keeping TTLs sub-second, invalidating on fork/exec/exit events, and
// continuing to require that the event's observed PPID matches the live parent
// in resolveAncestorAgentContext prevents stale attribution across PID reuse.
type procParentCache struct {
	mu      sync.Mutex
	gen     uint64 // bumped by Invalidate so concurrent reads cannot re-insert stale entries
	entries map[uint32]procParentEntry
	now     func() int64
	read    func(uint32) (uint32, bool)
}

func newProcParentCache(read func(uint32) (uint32, bool), now func() int64) *procParentCache {
	return &procParentCache{
		entries: make(map[uint32]procParentEntry),
		now:     now,
		read:    read,
	}
}

var procMonoBase = time.Now()

func procMonotonicNanos() int64 {
	return int64(time.Since(procMonoBase))
}

var procParents = newProcParentCache(readProcParentPID, procMonotonicNanos)

func (c *procParentCache) Lookup(pid uint32) (uint32, bool) {
	if pid <= 1 {
		return 0, false
	}

	now := c.now()
	c.mu.Lock()
	if entry, exists := c.entries[pid]; exists && now < entry.expires {
		c.mu.Unlock()
		return entry.parent, entry.ok
	}
	gen := c.gen
	c.mu.Unlock()

	parent, ok := c.read(pid)

	ttl := procParentNegativeTTL
	if ok {
		ttl = procParentPositiveTTL
	}
	curNow := c.now()
	expires := curNow + int64(ttl)

	c.mu.Lock()
	if c.gen == gen {
		if len(c.entries) >= procParentCacheMaxEntries {
			for k, entry := range c.entries {
				if curNow >= entry.expires {
					delete(c.entries, k)
				}
			}
			if len(c.entries) >= procParentCacheMaxEntries {
				clear(c.entries)
			}
		}
		c.entries[pid] = procParentEntry{
			parent:  parent,
			ok:      ok,
			expires: expires,
		}
	}
	c.mu.Unlock()

	return parent, ok
}

func (c *procParentCache) Invalidate(pid uint32) {
	c.mu.Lock()
	delete(c.entries, pid)
	c.gen++
	c.mu.Unlock()
}
