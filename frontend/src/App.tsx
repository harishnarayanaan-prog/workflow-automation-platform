import { useEffect, useState } from "react";
import {
  fetchRuns,
  fetchWorkflows,
  RunRecord,
  triggerManualRun,
  WorkflowDefinition,
} from "./api";

export function App() {
  const [workflows, setWorkflows] = useState<WorkflowDefinition[]>([]);
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [selectedRun, setSelectedRun] = useState<RunRecord | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [runningId, setRunningId] = useState<string | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [wfs, rns] = await Promise.all([fetchWorkflows(), fetchRuns()]);
      setWorkflows(wfs);
      setRuns(rns);
      if (rns.length > 0 && !selectedRun) {
        setSelectedRun(rns[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleManualRun = async (workflowId: string) => {
    setRunningId(workflowId);
    setError(null);
    try {
      const record = await triggerManualRun(workflowId);
      setRuns((prev) => [record, ...prev]);
      setSelectedRun(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Manual run failed");
    } finally {
      setRunningId(null);
    }
  };

  return (
    <div style={{ fontFamily: "system-ui, sans-serif", maxWidth: 1080, margin: "0 auto", padding: 24 }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0 }}>FlowForge Dashboard</h1>
          <p style={{ margin: "4px 0 0", color: "#475569" }}>
            Self-hosted workflow automation engine
          </p>
        </div>
        <button type="button" onClick={() => void loadAll()} disabled={loading}>
          Refresh
        </button>
      </header>

      {loading && <div role="status">Loading workflows and runs...</div>}
      {error && (
        <div role="alert" style={{ background: "#fee2e2", color: "#991b1b", padding: 12, borderRadius: 6, marginBottom: 16 }}>
          Error: {error}
        </div>
      )}

      {!loading && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 24 }}>
          <section aria-label="Workflows">
            <h2>Workflows</h2>
            {workflows.length === 0 ? (
              <p>No workflows registered yet.</p>
            ) : (
              <ul style={{ listStyle: "none", padding: 0, display: "grid", gap: 12 }}>
                {workflows.map((wf) => (
                  <li key={wf.id} style={{ border: "1px solid #cbd5e1", borderRadius: 8, padding: 12 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div>
                        <strong>{wf.name}</strong>{" "}
                        <span style={{ color: "#64748b", fontSize: 12 }}>({wf.trigger.type})</span>
                        <div style={{ fontSize: 13, color: "#475569" }}>
                          {wf.steps.length} steps
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleManualRun(wf.id)}
                        disabled={runningId === wf.id}
                      >
                        {runningId === wf.id ? "Running..." : "Run Now"}
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section aria-label="Run History">
            <h2>Run History</h2>
            {runs.length === 0 ? (
              <p>No runs recorded yet.</p>
            ) : (
              <ul style={{ listStyle: "none", padding: 0, display: "grid", gap: 8 }}>
                {runs.map((run) => (
                  <li key={run.run_id}>
                    <button
                      type="button"
                      onClick={() => setSelectedRun(run)}
                      style={{
                        width: "100%",
                        textAlign: "left",
                        padding: 10,
                        borderRadius: 6,
                        border: selectedRun?.run_id === run.run_id ? "2px solid #2563eb" : "1px solid #cbd5e1",
                        background: "#fff",
                        cursor: "pointer",
                      }}
                    >
                      <strong>{run.run_id}</strong> — {run.workflow_id} [{run.status}]
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}

      {selectedRun && (
        <section aria-label="Run Detail" style={{ marginTop: 24, borderTop: "1px solid #e2e8f0", paddingTop: 16 }}>
          <h2>Run Detail: {selectedRun.run_id}</h2>
          <p>
            Workflow: <strong>{selectedRun.workflow_id}</strong> | Status:{" "}
            <strong>{selectedRun.status}</strong> | Trigger: {selectedRun.trigger_type}
          </p>
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ textAlign: "left", borderBottom: "1px solid #cbd5e1" }}>
                <th>Step</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Error</th>
              </tr>
            </thead>
            <tbody>
              {Object.values(selectedRun.steps).map((step) => (
                <tr key={step.step_id} style={{ borderBottom: "1px solid #f1f5f9" }}>
                  <td>{step.step_id}</td>
                  <td>{step.status}</td>
                  <td>{step.attempts}</td>
                  <td>{step.error ?? "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}

export default App;
