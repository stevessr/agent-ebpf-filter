import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { ExecutionGraphCorrelationFinding } from "../src/types/executionGraph";
import {
  filterCorrelations,
  formatCorrelationKind,
  formatCorrelationSpan,
  resolvePrimaryNodeId,
  sortCorrelations,
} from "../src/views/execution-graph/correlationHelpers";

const sampleFindings: ExecutionGraphCorrelationFinding[] = [
  {
    id: "corr-med",
    kind: "burst_fork_fanout",
    severity: "medium",
    title: "Burst fork storm",
    summary: "Process spawned 6 child tasks within window",
    planes: ["PROC"],
    pids: [404],
    nodeIds: ["proc:404"],
    evidenceEventCount: 6,
    firstSeenUnixMs: 1000,
    lastSeenUnixMs: 1450,
  },
  {
    id: "corr-crit",
    kind: "lethal_trifecta_chain",
    severity: "critical",
    title: "Secret read + external egress chain",
    summary: "Untrusted MCP input followed by secret read and external socket",
    planes: ["MCP", "FS", "NET"],
    pids: [101],
    nodeIds: ["tool:read_config", "proc:101"],
    evidenceEventCount: 5,
    firstSeenUnixMs: 2000,
    lastSeenUnixMs: 4500,
  },
  {
    id: "corr-high",
    kind: "cross_process_file_relay",
    severity: "high",
    title: "Cross-process staging relay via /tmp",
    summary: "PID 202 wrote staging file read by child PID 203",
    planes: ["FS", "PROC"],
    pids: [202, 203],
    evidenceEventCount: 4,
  },
];

test("sortCorrelations orders critical -> high -> medium and then evidence count", () => {
  const sorted = sortCorrelations(sampleFindings);
  expect(sorted.map((item) => item.id)).toEqual([
    "corr-crit",
    "corr-high",
    "corr-med",
  ]);
});

test("filterCorrelations narrows by severity and kind", () => {
  expect(filterCorrelations(sampleFindings, "high", "")).toHaveLength(1);
  expect(
    filterCorrelations(sampleFindings, "all", "lethal_trifecta_chain")[0]?.id,
  ).toBe("corr-crit");
});

test("resolvePrimaryNodeId prefers visible nodeIds then falls back to proc:<pid>", () => {
  const nodes = new Set(["proc:101", "proc:202"]);
  expect(resolvePrimaryNodeId(sampleFindings[1], nodes)).toBe("proc:101");
  expect(resolvePrimaryNodeId(sampleFindings[2], nodes)).toBe("proc:202");
  expect(resolvePrimaryNodeId(sampleFindings[0], nodes)).toBeNull();
});

test("formatCorrelationKind and formatCorrelationSpan format cleanly", () => {
  expect(formatCorrelationKind("inode_alias_evasion")).toBe(
    "Inode Alias Evasion",
  );
  expect(formatCorrelationKind("custom_motif")).toBe("Custom Motif");
  expect(formatCorrelationSpan(1000, 1450)).toBe("450 ms span");
  expect(formatCorrelationSpan(2000, 4500)).toBe("2.5 s span");
  expect(formatCorrelationSpan(0, 0)).toBe("");
});

test("ExecutionGraphCorrelationsPanel honors UI design contract and composable preserves state", () => {
  const panelSrc = readFileSync(
    new URL(
      "../src/views/execution-graph/ExecutionGraphCorrelationsPanel.vue",
      import.meta.url,
    ),
    "utf8",
  );
  const composableSrc = readFileSync(
    new URL(
      "../src/composables/execution-graph/useExecutionGraph.ts",
      import.meta.url,
    ),
    "utf8",
  );

  expect(panelSrc).toContain("var(--surface-2)");
  expect(panelSrc).toContain("var(--border)");
  expect(panelSrc).toContain("var(--ui-focus)");
  expect(panelSrc).toContain("prefers-reduced-motion: reduce");
  expect(panelSrc).toContain(":focus-visible");
  expect(panelSrc).not.toMatch(/(?:linear|radial|conic)-gradient\s*\(/);
  expect(panelSrc).not.toMatch(/font-weight:\s*(?:600|700)/);
  expect(panelSrc).not.toMatch(/<svg\b/);

  expect(composableSrc).toContain("cloneCorrelationFinding");
  expect(composableSrc).toContain("normalizeCorrelationSummary");
  expect(composableSrc).toContain("correlations:");
});
