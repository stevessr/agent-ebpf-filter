import type {
  ExecutionGraphCorrelationFinding,
  ExecutionGraphCorrelationSeverity,
} from "../../types/executionGraph";

export const CORRELATION_KIND_LABELS: Record<string, string> = {
  cross_process_file_relay: "Cross-Process File Relay",
  inode_alias_evasion: "Inode Alias Evasion",
  lethal_trifecta_chain: "Lethal Trifecta Chain",
  tool_to_os_dropdown_cascade: "Tool -> OS Cascade",
  burst_fork_fanout: "Burst Fork Fanout",
};

export const SEVERITY_META: Record<
  ExecutionGraphCorrelationSeverity,
  { label: string; toneClass: string; rank: number }
> = {
  critical: { label: "Critical", toneClass: "sev-critical", rank: 3 },
  high: { label: "High", toneClass: "sev-high", rank: 2 },
  medium: { label: "Medium", toneClass: "sev-medium", rank: 1 },
};

export function normalizeSeverity(
  raw: string | undefined,
): ExecutionGraphCorrelationSeverity {
  const lowered = String(raw ?? "").trim().toLowerCase();
  if (lowered === "critical") return "critical";
  if (lowered === "high") return "high";
  return "medium";
}

export function formatCorrelationKind(kind: string): string {
  if (CORRELATION_KIND_LABELS[kind]) {
    return CORRELATION_KIND_LABELS[kind];
  }
  return kind
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function sortCorrelations(
  findings: readonly ExecutionGraphCorrelationFinding[],
): ExecutionGraphCorrelationFinding[] {
  return [...findings].sort((a, b) => {
    const rankDiff =
      SEVERITY_META[normalizeSeverity(b.severity)].rank -
      SEVERITY_META[normalizeSeverity(a.severity)].rank;
    if (rankDiff !== 0) return rankDiff;
    const evDiff = (b.evidenceEventCount ?? 0) - (a.evidenceEventCount ?? 0);
    if (evDiff !== 0) return evDiff;
    return a.id.localeCompare(b.id);
  });
}

export function filterCorrelations(
  findings: readonly ExecutionGraphCorrelationFinding[],
  severity: "all" | ExecutionGraphCorrelationSeverity,
  kind: string,
): ExecutionGraphCorrelationFinding[] {
  return sortCorrelations(findings).filter((item) => {
    const matchesSeverity =
      severity === "all" || normalizeSeverity(item.severity) === severity;
    const matchesKind = !kind || item.kind === kind;
    return matchesSeverity && matchesKind;
  });
}

export function resolvePrimaryNodeId(
  finding: Pick<ExecutionGraphCorrelationFinding, "nodeIds" | "pids">,
  availableNodeIds: ReadonlySet<string>,
): string | null {
  for (const id of finding.nodeIds ?? []) {
    if (availableNodeIds.has(id)) {
      return id;
    }
  }
  for (const pid of finding.pids ?? []) {
    const procNodeId = `proc:${pid}`;
    if (availableNodeIds.has(procNodeId)) {
      return procNodeId;
    }
  }
  return null;
}

export function formatCorrelationSpan(
  firstSeenUnixMs?: number,
  lastSeenUnixMs?: number,
): string {
  if (!firstSeenUnixMs || !lastSeenUnixMs || lastSeenUnixMs < firstSeenUnixMs) {
    return "";
  }
  const delta = lastSeenUnixMs - firstSeenUnixMs;
  if (delta < 1000) return `${delta} ms span`;
  return `${(delta / 1000).toFixed(1)} s span`;
}
