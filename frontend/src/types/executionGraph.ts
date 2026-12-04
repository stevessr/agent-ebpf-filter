export interface ExecutionGraphNode {
  id: string;
  kind: string;
  label: string;
  subtitle?: string;
  pid?: number;
  riskScore?: number;
  metadata?: Record<string, string>;
}

export interface ExecutionGraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  label?: string;
}

export type ExecutionGraphCorrelationSeverity = "critical" | "high" | "medium";

export interface ExecutionGraphCorrelationFinding {
  id: string;
  kind: string;
  severity: ExecutionGraphCorrelationSeverity | string;
  title: string;
  summary: string;
  planes: string[];
  pids?: number[];
  nodeIds?: string[];
  evidenceEventCount: number;
  firstSeenUnixMs?: number;
  lastSeenUnixMs?: number;
  metadata?: Record<string, string>;
}

export interface ExecutionGraphCorrelationSummary {
  total: number;
  byKind?: Record<string, number>;
  maxSeverity?: string;
  truncated?: boolean;
}

export interface ExecutionGraphResponse {
  eventCount: number;
  source: string;
  nodeCounts?: Record<string, number>;
  edgeCounts?: Record<string, number>;
  truncated: boolean;
  omittedEventCount: number;
  omittedNodeCount: number;
  omittedEdgeCount: number;
  truncatedFieldCount: number;
  nodes: ExecutionGraphNode[];
  edges: ExecutionGraphEdge[];
  correlations?: ExecutionGraphCorrelationFinding[];
  correlationSummary?: ExecutionGraphCorrelationSummary;
}

export interface ExecutionGraphFilterState {
  limit: number;
  agentRunId: string;
  toolCallId: string;
  traceId: string;
  pid: string;
  processTree: boolean;
  comm: string;
  toolName: string;
  path: string;
  domain: string;
  decision: string;
  riskMin: number;
  timePreset: "all" | "15m" | "1h" | "6h" | "24h" | "7d" | "custom";
  since: string;
  until: string;
}

export const executionDetailTabs = [
  "processes",
  "files",
  "network",
  "policy",
  "edges",
  "metadata",
] as const;

export type ExecutionDetailTab = (typeof executionDetailTabs)[number];
