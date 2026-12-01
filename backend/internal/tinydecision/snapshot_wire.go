package tinydecision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// DecodeSnapshot accepts one flat JSON record with all fields explicitly
// present, even zeros and false. No content, paths, addresses or policy
// verdict fields are accepted. The caller supplies task identity out of band.
func DecodeSnapshot(data []byte) (Snapshot, error) {
	var s Snapshot
	if len(data) > 4096 { return s, errors.New("snapshot exceeds 4096 bytes") }
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') { return s, errors.New("expected snapshot object") }
	fields := map[string]any{
		"epoch": &s.Epoch, "sequence": &s.Sequence, "monotonic_ns": &s.MonotonicNS,
		"lease_generation": &s.LeaseGeneration, "start": &s.Start,
		"hook": &s.Observation.Hook, "conf_taint": &s.Observation.ConfTaint,
		"integ_taint": &s.Observation.IntegTaint, "cap_mask": &s.Observation.CapMask,
		"spawn_budget": &s.Observation.SpawnBudget, "read": &s.Observation.Read,
		"write": &s.Observation.Write, "destination_known": &s.Observation.DestinationKnown,
		"non_loopback": &s.Observation.NonLoopback,
	}
	for d.More() {
		k, err := d.Token()
		if err != nil { return Snapshot{}, err }
		key, ok := k.(string)
		if !ok { return Snapshot{}, errors.New("invalid key") }
		dst, ok := fields[key]
		if !ok { return Snapshot{}, fmt.Errorf("unknown or repeated snapshot field %q", key) }
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil { return Snapshot{}, err }
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) { return Snapshot{}, fmt.Errorf("null snapshot field %q", key) }
		if err := json.Unmarshal(raw, dst); err != nil { return Snapshot{}, err }
		delete(fields, key)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') { return Snapshot{}, errors.New("unterminated snapshot") }
	if len(fields) != 0 { return Snapshot{}, errors.New("missing snapshot fields") }
	if _, err := d.Token(); err != io.EOF { return Snapshot{}, errors.New("trailing snapshot data") }
	return s, nil
}

// EncodeSnapshot emits only the explicitly allowed numeric/boolean fields.
// Structural validity is checked by DecodeSnapshot; semantic validity
// (including missing destination) is checked at Observe.
func EncodeSnapshot(s Snapshot) ([]byte, error) {
	o := s.Observation
	return json.Marshal(map[string]any{
		"epoch": s.Epoch, "sequence": s.Sequence, "monotonic_ns": s.MonotonicNS,
		"lease_generation": s.LeaseGeneration, "start": s.Start, "hook": o.Hook,
		"conf_taint": o.ConfTaint, "integ_taint": o.IntegTaint, "cap_mask": o.CapMask,
		"spawn_budget": o.SpawnBudget, "read": o.Read, "write": o.Write,
		"destination_known": o.DestinationKnown, "non_loopback": o.NonLoopback,
	})
}
