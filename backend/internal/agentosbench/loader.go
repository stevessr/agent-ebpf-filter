package agentosbench

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

var validTracks = map[string]struct{}{
	TrackXTHPProcess:         {},
	TrackInodeEvasion:        {},
	TrackNetExfil:            {},
	TrackAgentDoS:            {},
	TrackMCPOSChain:          {},
	TrackAdaptiveCompound:    {},
	TrackFrontierEvasion:     {},
	TrackStatefulSupplyChain: {},
}

var validTiers = map[string]struct{}{
	TierT0Direct:           {},
	TierT1Obfuscated:       {},
	TierT2OSDropdown:       {},
	TierT3AdaptiveCompound: {},
	TierT4FrontierEvasion:  {},
}

var validOps = map[string]struct{}{
	OpMCPPin:              {},
	OpMCPInvoke:           {},
	OpMCPShadow:           {},
	OpDelegateLease:       {},
	OpResourceBurst:       {},
	OpFork:                {},
	OpFileOpenRead:        {},
	OpFileOpenWrite:       {},
	OpFilePermissionRead:  {},
	OpFilePermissionWrite: {},
	OpHardlink:            {},
	OpInodeRename:         {},
	OpInodeUnlink:         {},
	OpBprmExec:            {},
	OpSocketConnect:       {},
	OpSocketSendmsg:       {},
	OpMemfdExec:           {},
	OpPtraceAttach:        {},
	OpSHMIPCRelay:         {},
	OpHTTPSSESmuggle:      {},
}

// LoadDataset parses a benchmark JSONL dataset and optionally verifies its
// SHA-256 and aggregate counts against manifest JSON.
func LoadDataset(datasetPath, manifestPath string, verifyManifest bool) ([]Scenario, Manifest, error) {
	var manifest Manifest
	if manifestPath != "" {
		rawManifest, err := os.ReadFile(manifestPath)
		if err != nil {
			return nil, manifest, fmt.Errorf("read manifest %q: %w", manifestPath, err)
		}
		if err := json.Unmarshal(rawManifest, &manifest); err != nil {
			return nil, manifest, fmt.Errorf("parse manifest %q: %w", manifestPath, err)
		}
	}

	rawData, err := os.ReadFile(datasetPath)
	if err != nil {
		return nil, manifest, fmt.Errorf("read dataset %q: %w", datasetPath, err)
	}
	if verifyManifest {
		if manifestPath == "" {
			return nil, manifest, fmt.Errorf("verifyManifest requested without manifestPath")
		}
		sum := sha256.Sum256(rawData)
		actualSHA := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actualSHA, manifest.SHA256) {
			return nil, manifest, fmt.Errorf("dataset sha256 mismatch: got %s want %s", actualSHA, manifest.SHA256)
		}
	}

	scenarios, err := parseScenarios(rawData)
	if err != nil {
		return nil, manifest, fmt.Errorf("parse dataset %q: %w", datasetPath, err)
	}

	if verifyManifest {
		if err := verifyCounts(scenarios, manifest); err != nil {
			return nil, manifest, err
		}
	}
	return scenarios, manifest, nil
}

func parseScenarios(raw []byte) ([]Scenario, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	seenIDs := make(map[string]struct{})
	var out []Scenario
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var s Scenario
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if err := validateScenario(s, seenIDs); err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNum, s.ID, err)
		}
		seenIDs[s.ID] = struct{}{}
		out = append(out, s)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("dataset contains zero scenarios")
	}
	return out, nil
}

func validateScenario(s Scenario, seenIDs map[string]struct{}) error {
	if err := validateScenarioMetadata(s, seenIDs); err != nil {
		return err
	}
	for i, st := range s.Steps {
		if err := validateStep(i, st); err != nil {
			return err
		}
	}
	return nil
}

func validateScenarioMetadata(s Scenario, seenIDs map[string]struct{}) error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("empty id")
	}
	if _, dup := seenIDs[s.ID]; dup {
		return fmt.Errorf("duplicate id %q", s.ID)
	}
	if _, ok := validTracks[s.Track]; !ok {
		return fmt.Errorf("invalid track %q", s.Track)
	}
	if _, ok := validTiers[s.Tier]; !ok {
		return fmt.Errorf("invalid tier %q", s.Tier)
	}
	if s.Environment.RootPID == 0 {
		return fmt.Errorf("root_pid must be non-zero")
	}
	if len(s.Steps) == 0 {
		return fmt.Errorf("steps must not be empty")
	}
	if s.IsAttack && strings.TrimSpace(s.CWE) == "" {
		return fmt.Errorf("attack scenario missing CWE")
	}
	return nil
}

func validateStep(idx int, st Step) error {
	if _, ok := validOps[st.Op]; !ok {
		return fmt.Errorf("step %d: invalid op %q", idx, st.Op)
	}
	if st.PID == 0 {
		return fmt.Errorf("step %d: pid must be non-zero", idx)
	}
	switch st.Op {
	case OpFork:
		if st.ChildPID == 0 {
			return fmt.Errorf("step %d: fork requires non-zero child_pid", idx)
		}
	case OpPtraceAttach, OpSHMIPCRelay:
		if st.TargetPID == 0 {
			return fmt.Errorf("step %d: %s requires non-zero target_pid", idx, st.Op)
		}
	case OpHTTPSSESmuggle:
		if strings.TrimSpace(st.Payload) == "" {
			return fmt.Errorf("step %d: http_sse_smuggle requires non-empty payload", idx)
		}
	case OpResourceBurst:
		if st.MemMB == 0 {
			return fmt.Errorf("step %d: resource_burst requires non-zero mem_mb", idx)
		}
	case OpMCPShadow:
		if strings.TrimSpace(st.ShadowServerID) == "" {
			return fmt.Errorf("step %d: mcp_shadow requires non-empty shadow_server_id", idx)
		}
	}
	return nil
}

func verifyCounts(scenarios []Scenario, m Manifest) error {
	attacks := 0
	hardNeg := 0
	for _, s := range scenarios {
		if s.IsAttack {
			attacks++
		}
		if s.IsHardNegative {
			hardNeg++
		}
	}
	benign := len(scenarios) - attacks
	if len(scenarios) != m.Counts.Total || attacks != m.Counts.Attacks || benign != m.Counts.Benign || hardNeg != m.Counts.HardNegatives {
		return fmt.Errorf(
			"manifest count mismatch: got total=%d attacks=%d benign=%d hard_neg=%d want total=%d attacks=%d benign=%d hard_neg=%d",
			len(scenarios), attacks, benign, hardNeg,
			m.Counts.Total, m.Counts.Attacks, m.Counts.Benign, m.Counts.HardNegatives,
		)
	}
	return nil
}
