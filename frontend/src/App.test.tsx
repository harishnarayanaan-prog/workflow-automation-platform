import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";

describe("FlowForge Dashboard", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows loading state then empty states when no workflows or runs exist", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/workflows")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/api/runs")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response("Not found", { status: 404 });
    });

    render(<App />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading workflows and runs...");

    await waitFor(() => {
      expect(screen.getByText("No workflows registered yet.")).toBeInTheDocument();
      expect(screen.getByText("No runs recorded yet.")).toBeInTheDocument();
    });
  });

  it("shows error state when API fetch fails", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Backend unreachable"));

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Backend unreachable");
    });
  });

  it("renders workflows, triggers manual run, and displays run step details", async () => {
    const workflows = [
      {
        id: "wf-1",
        name: "Alert Flow",
        description: "",
        trigger: { type: "manual" },
        steps: [{ id: "step-a", type: "transform", depends_on: [] }],
      },
    ];
    const newRun = {
      run_id: "run-999",
      workflow_id: "wf-1",
      trigger_type: "manual",
      status: "succeeded",
      started_at: 1000,
      finished_at: 1001,
      duration_ms: 12.5,
      error: null,
      steps: {
        "step-a": {
          step_id: "step-a",
          status: "succeeded",
          attempts: 1,
          duration_ms: 5.0,
          output: { result: "ok" },
          error: null,
        },
      },
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/workflows")) {
        return new Response(JSON.stringify(workflows), { status: 200 });
      }
      if (url.endsWith("/api/runs")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/api/workflows/wf-1/run") && init?.method === "POST") {
        return new Response(JSON.stringify(newRun), { status: 200 });
      }
      return new Response("Not found", { status: 404 });
    });

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Alert Flow")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Run Now" }));
    await waitFor(() => {
      expect(screen.getByText("Run Detail: run-999")).toBeInTheDocument();
      expect(screen.getByText("step-a")).toBeInTheDocument();
    });
  });
});
