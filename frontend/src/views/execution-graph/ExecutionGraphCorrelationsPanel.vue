<script setup lang="ts">
import { computed, ref } from "vue";
import {
  AimOutlined,
  AlertOutlined,
  BranchesOutlined,
  RadarChartOutlined,
} from "@ant-design/icons-vue";
import type {
  ExecutionGraphCorrelationFinding,
  ExecutionGraphCorrelationSeverity,
  ExecutionGraphCorrelationSummary,
} from "../../types/executionGraph";
import {
  SEVERITY_META,
  filterCorrelations,
  formatCorrelationKind,
  formatCorrelationSpan,
  normalizeSeverity,
  resolvePrimaryNodeId,
} from "./correlationHelpers";

const props = defineProps<{
  correlations: ExecutionGraphCorrelationFinding[];
  summary?: ExecutionGraphCorrelationSummary;
  availableNodeIds: Set<string>;
  selectedNodeId: string;
}>();

const emit = defineEmits<{
  (event: "select-node", id: string): void;
  (event: "focus-pid", pid: number): void;
}>();

const activeSeverity = ref<"all" | ExecutionGraphCorrelationSeverity>("all");
const activeKind = ref<string>("");

const severityFilters: Array<{
  key: "all" | ExecutionGraphCorrelationSeverity;
  label: string;
}> = [
  { key: "all", label: "All" },
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
];

const kindOptions = computed(() => {
  const seen = new Set<string>();
  for (const item of props.correlations) {
    if (item.kind) seen.add(item.kind);
  }
  return [...seen].sort((a, b) => a.localeCompare(b));
});

const visibleFindings = computed(() =>
  filterCorrelations(props.correlations, activeSeverity.value, activeKind.value),
);

const totalCount = computed(
  () => props.summary?.total ?? props.correlations.length,
);

const maxSeverityMeta = computed(() => {
  if (!props.correlations.length) return null;
  const sev = normalizeSeverity(
    props.summary?.maxSeverity ?? props.correlations[0]?.severity,
  );
  return SEVERITY_META[sev];
});

const focusFindingNode = (finding: ExecutionGraphCorrelationFinding) => {
  const targetId = resolvePrimaryNodeId(finding, props.availableNodeIds);
  if (targetId) {
    emit("select-node", targetId);
  }
};
</script>

<template>
  <section
    class="corr-panel"
    aria-label="Cross-Layer Runtime Correlations"
  >
    <div class="corr-header">
      <div class="corr-title-group">
        <span class="corr-heading">
          <BranchesOutlined /> Cross-Layer Correlations
        </span>
        <span class="corr-count-pill">
          {{ totalCount }} detected
        </span>
        <span
          v-if="maxSeverityMeta"
          class="corr-sev-badge"
          :class="maxSeverityMeta.toneClass"
        >
          <AlertOutlined /> Max: {{ maxSeverityMeta.label }}
        </span>
        <span v-if="summary?.truncated" class="corr-truncated-pill">
          Bounded output
        </span>
      </div>

      <div v-if="correlations.length > 0" class="corr-filter-row">
        <button
          v-for="item in severityFilters"
          :key="item.key"
          type="button"
          class="corr-filter-btn"
          :class="{ active: activeSeverity === item.key }"
          :aria-pressed="activeSeverity === item.key"
          @click="activeSeverity = item.key"
        >
          {{ item.label }}
        </button>
        <button
          v-for="kind in kindOptions"
          :key="kind"
          type="button"
          class="corr-filter-btn"
          :class="{ active: activeKind === kind }"
          :aria-pressed="activeKind === kind"
          @click="activeKind = activeKind === kind ? '' : kind"
        >
          {{ formatCorrelationKind(kind) }}
        </button>
      </div>
    </div>

    <div v-if="correlations.length === 0" class="corr-empty">
      No cross-layer causal motifs triggered in the current graph window.
    </div>

    <div v-else-if="visibleFindings.length === 0" class="corr-empty">
      No correlation findings match the selected severity or motif filter.
    </div>

    <div v-else class="corr-list">
      <article
        v-for="finding in visibleFindings"
        :key="finding.id"
        class="corr-card"
        :class="{
          'corr-card-selected':
            resolvePrimaryNodeId(finding, availableNodeIds) === selectedNodeId &&
            selectedNodeId !== '',
        }"
      >
        <div class="corr-card-top">
          <span
            class="corr-sev-badge"
            :class="SEVERITY_META[normalizeSeverity(finding.severity)].toneClass"
          >
            {{ SEVERITY_META[normalizeSeverity(finding.severity)].label }}
          </span>
          <span class="corr-kind-label">
            {{ formatCorrelationKind(finding.kind) }}
          </span>
          <span class="corr-meta-stat">
            {{ finding.evidenceEventCount }} events
          </span>
          <span
            v-if="
              formatCorrelationSpan(
                finding.firstSeenUnixMs,
                finding.lastSeenUnixMs,
              )
            "
            class="corr-meta-stat"
          >
            {{
              formatCorrelationSpan(
                finding.firstSeenUnixMs,
                finding.lastSeenUnixMs,
              )
            }}
          </span>
        </div>

        <h4 class="corr-card-title">{{ finding.title }}</h4>
        <p class="corr-card-summary">{{ finding.summary }}</p>

        <div class="corr-card-footer">
          <div class="corr-planes">
            <span
              v-for="plane in finding.planes"
              :key="plane"
              class="corr-plane-chip"
            >
              {{ plane }}
            </span>
          </div>
          <div class="corr-actions">
            <button
              v-if="resolvePrimaryNodeId(finding, availableNodeIds)"
              type="button"
              class="corr-action-btn"
              @click="focusFindingNode(finding)"
            >
              <AimOutlined /> Focus Node
            </button>
            <button
              v-if="finding.pids && finding.pids.length > 0"
              type="button"
              class="corr-action-btn"
              @click="emit('focus-pid', finding.pids[0])"
            >
              <RadarChartOutlined /> Listen PID {{ finding.pids[0] }}
            </button>
          </div>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.corr-panel {
  background: var(--surface-2);
  border: 0.5px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.corr-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}
.corr-title-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.corr-heading {
  font-size: 15px;
  font-weight: 500;
  color: var(--text-primary);
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.corr-count-pill,
.corr-truncated-pill {
  font-size: 12px;
  font-weight: 400;
  padding: 2px 8px;
  border-radius: 8px;
  border: 0.5px solid var(--border);
  background: var(--surface-1);
  color: var(--text-secondary);
}
.corr-truncated-pill {
  color: var(--text-warning);
  background: var(--bg-warning);
}
.corr-filter-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.corr-filter-btn,
.corr-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  font-size: 12px;
  font-weight: 500;
  border-radius: 8px;
  border: 0.5px solid var(--border);
  background: var(--surface-1);
  color: var(--text-secondary);
  cursor: pointer;
}
.corr-filter-btn.active {
  background: var(--bg-accent);
  color: var(--text-accent);
  border-color: var(--border-accent);
}
.corr-action-btn:hover,
.corr-filter-btn:hover {
  border-color: var(--border-accent);
  color: var(--text-primary);
}
.corr-filter-btn:focus-visible,
.corr-action-btn:focus-visible {
  outline: 2px solid var(--ui-focus);
  outline-offset: 2px;
}
.corr-empty {
  font-size: 13px;
  color: var(--text-muted);
  padding: 6px 2px;
}
.corr-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
  gap: 10px;
}
.corr-card {
  background: var(--surface-1);
  border: 0.5px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.corr-card-selected {
  border-color: var(--border-accent);
  background: var(--bg-accent);
}
.corr-card-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.corr-sev-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  font-weight: 500;
  padding: 1px 8px;
  border-radius: 6px;
  border: 0.5px solid var(--border);
}
.sev-critical {
  background: var(--bg-danger);
  color: var(--text-danger);
  border-color: var(--border-danger);
}
.sev-high {
  background: var(--bg-warning);
  color: var(--text-warning);
  border-color: var(--border-warning);
}
.sev-medium {
  background: var(--bg-accent);
  color: var(--text-accent);
  border-color: var(--border-accent);
}
.corr-kind-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-primary);
}
.corr-meta-stat {
  font-size: 12px;
  color: var(--text-muted);
}
.corr-card-title {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--text-primary);
  line-height: 1.4;
}
.corr-card-summary {
  margin: 0;
  font-size: 13px;
  font-weight: 400;
  color: var(--text-secondary);
  line-height: 1.45;
}
.corr-card-footer {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-top: auto;
}
.corr-planes {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.corr-plane-chip {
  font-size: 12px;
  font-family: var(--font-mono);
  padding: 1px 6px;
  border-radius: 6px;
  border: 0.5px solid var(--border);
  background: var(--surface-2);
  color: var(--text-secondary);
}
.corr-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
@media (prefers-reduced-motion: reduce) {
  .corr-filter-btn,
  .corr-action-btn,
  .corr-card {
    transition: none;
  }
}
</style>
