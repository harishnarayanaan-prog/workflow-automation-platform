export interface StepDefinition {
  id: string;
  type: string;
  depends_on: string[];
}

export interface WorkflowDefinition {
  id: string;
  name: string;
  description: string;
  trigger: {
    type: string;
    interval_seconds?: number | null;
  };
  steps: StepDefinition[];
}

export interface StepResult {
  step_id: string;
  status: "pending" | "running" | "succeeded" | "failed" | "skipped";
  attempts: number;
  duration_ms: number | null;
  output: unknown;
  error: string | null;
}

export interface RunRecord {
  run_id: string;
  workflow_id: string;
  trigger_type: string;
  status: "pending" | "running" | "succeeded" | "failed" | "timed_out";
  started_at: number;
  finished_at: number | null;
  duration_ms: number | null;
  error: string | null;
  steps: Record<string, StepResult>;
}

const API_BASE = "";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${url}`, init);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchWorkflows(): Promise<WorkflowDefinition[]> {
  return requestJson<WorkflowDefinition[]>("/api/workflows");
}

export function fetchRuns(): Promise<RunRecord[]> {
  return requestJson<RunRecord[]>("/api/runs");
}

export function triggerManualRun(workflowId: string): Promise<RunRecord> {
  return requestJson<RunRecord>(`/api/workflows/${encodeURIComponent(workflowId)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload: {} }),
  });
}
