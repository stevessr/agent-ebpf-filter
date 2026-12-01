package agentifc

import (
	"net/netip"
	"testing"
)

func TestTinyPreHookObservation(t *testing.T) {
	k := NewKernelIFCSimulator()
	lease := DefaultRootLease("test", CapAll, 8)
	k.SeedProcess(1, lease)
	k.ClassifyPath("/synthetic", ConfSecret, IntegUntrusted)
	before, gen, err := k.TinyPreHookObservation(1, TinyPreHook{Hook: 1, FileFlags: OpenReadOnly})
	if err != nil || gen != lease.Generation || before.ConfTaint != 0 || before.IntegTaint != 0 || !before.Read || before.Write { t.Fatalf("%+v %d %v", before, gen, err) }
	if d := k.FileOpen(1, "/synthetic", OpenReadOnly); !d.Allowed { t.Fatal(d) }
	after, _, err := k.TinyPreHookObservation(1, TinyPreHook{Hook: 6, Destination: netip.MustParseAddr("192.0.2.1")})
	if err != nil || after.ConfTaint != ConfSecret || after.IntegTaint != IntegUntrusted || !after.NonLoopback || !after.DestinationKnown { t.Fatalf("%+v %v", after, err) }
	if _, _, err := k.TinyPreHookObservation(1, TinyPreHook{Hook: 7}); err == nil { t.Fatal("unknown destination accepted") }
	if _, _, err := k.TinyPreHookObservation(2, TinyPreHook{Hook: 0}); err == nil { t.Fatal("untracked task accepted") }
	if _, _, err := k.TinyPreHookObservation(1, TinyPreHook{Hook: 2}); err == nil { t.Fatal("empty permission mask accepted") }
	loop, _, err := k.TinyPreHookObservation(1, TinyPreHook{Hook: 7, Destination: netip.MustParseAddr("::ffff:127.0.0.1")})
	if err != nil || !loop.DestinationKnown || loop.NonLoopback { t.Fatalf("%+v %v", loop, err) }
}
