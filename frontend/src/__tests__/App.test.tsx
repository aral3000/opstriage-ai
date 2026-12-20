import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { IncidentDetail, IncidentSummary } from "../types";

const sampleSummary: IncidentSummary = {
  id: 1,
  fingerprint: "sim-db-pool-leak",
  source: "simulator",
  service: "payments-api",
  title: "Payments API QueuePool limit reached",
  severity: "P1",
  status: "AWAITING_APPROVAL",
  prompt_injection_flagged: true,
  matched_runbook_slug: "db-pool-exhausted",
  occurrence_count: 1,
  created_at: "2026-12-20T01:00:00Z",
  updated_at: "2026-12-20T01:00:00Z",
};

const sampleDetail: IncidentDetail = {
  ...sampleSummary,
  redacted_log: "TimeoutError dsn=postgresql://app:[REDACTED]@[REDACTED_IPV4]:5432/payments",
  redaction_counts: { db_credentials: 1, ipv4: 1 },
  injection_matches: ["ignore_instructions"],
  summary: "Matched runbook 'PostgreSQL Connection Pool Exhausted'.",
  root_cause_hypothesis: "Leaked session outside async context manager.",
  suggested_commands: ["kubectl get pods -n prod -l app=payments-api"],
  blocked_commands: ["rm -rf /var/log"],
  post_mortem_draft: "Impact: Checkout 500s.",
  runs: [
    {
      id: 10,
      trace_id: "trace123",
      model_used: "rule-based-v1",
      mode: "fallback",
      fallback_reason: "GEMINI_API_KEY not configured",
      input_tokens: 0,
      output_tokens: 0,
      latency_ms: 4,
      status: "COMPLETED",
      created_at: "2026-12-20T01:00:00Z",
      tool_calls: [
        {
          id: 100,
          step_order: 1,
          tool_name: "guardrail_input",
          status: "FLAGGED",
          latency_ms: 1,
          input_summary: "raw_log length=120",
          output_summary: "redacted=db_credentials:1",
          created_at: "2026-12-20T01:00:00Z",
        },
      ],
    },
  ],
  approvals: [],
};

function mockFetch(routes: Record<string, () => Response>) {
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string | URL | Request) => {
      const key = String(url).replace(/^\/api/, "");
      const handler = routes[key];
      if (!handler) {
        return Promise.resolve(new Response(JSON.stringify({ detail: `Unmocked: ${key}` }), { status: 404 }));
      }
      return Promise.resolve(handler());
    })
  );
}

describe("OpsTriage AI Console", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state when no incidents exist", async () => {
    mockFetch({
      "/healthz": () => new Response(JSON.stringify({ status: "ok", database: "up", llm_configured: false, langfuse_configured: false }), { status: 200 }),
      "/simulator/scenarios": () => new Response(JSON.stringify([]), { status: 200 }),
      "/incidents": () => new Response(JSON.stringify([]), { status: 200 }),
    });

    render(<App />);
    expect(await screen.findByText(/No incidents match the current filter/i)).toBeInTheDocument();
  });

  it("renders error state with retry when incidents request fails", async () => {
    mockFetch({
      "/healthz": () => new Response(JSON.stringify({ status: "degraded", database: "down", llm_configured: false, langfuse_configured: false }), { status: 503 }),
      "/simulator/scenarios": () => new Response(JSON.stringify([]), { status: 200 }),
      "/incidents": () => new Response(JSON.stringify({ detail: "Database unreachable" }), { status: 503 }),
    });

    render(<App />);
    expect(await screen.findByText("Database unreachable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("validates reviewer name and submits HITL approval decision", async () => {
    const resolved: IncidentDetail = {
      ...sampleDetail,
      status: "RESOLVED",
      approvals: [
        {
          id: 1,
          reviewer: "aral",
          decision: "APPROVED",
          note: "Diagnostics safe",
          previous_status: "AWAITING_APPROVAL",
          new_status: "RESOLVED",
          created_at: "2026-12-20T01:05:00Z",
        },
      ],
    };

    mockFetch({
      "/healthz": () => new Response(JSON.stringify({ status: "ok", database: "up", llm_configured: false, langfuse_configured: false }), { status: 200 }),
      "/simulator/scenarios": () =>
        new Response(
          JSON.stringify([
            { id: "db-pool-leak", label: "DB Pool", service: "payments-api", title: "Pool", description: "desc" },
          ]),
          { status: 200 }
        ),
      "/incidents": () => new Response(JSON.stringify([sampleSummary]), { status: 200 }),
      "/incidents/1": () => new Response(JSON.stringify(sampleDetail), { status: 200 }),
      "/incidents/1/decision": () => new Response(JSON.stringify(resolved), { status: 200 }),
    });

    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByText(/Prompt injection pattern detected/i)).toBeInTheDocument();
    expect(screen.getByText("rm -rf /var/log")).toBeInTheDocument();

    // Validation triggers when reviewer is blank.
    await user.click(screen.getByRole("button", { name: "Approve Diagnostics" }));
    expect(await screen.findByText(/Enter a reviewer name/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText("Reviewer name"), "aral");
    await user.type(screen.getByLabelText("Decision note (optional)"), "Diagnostics safe");
    await user.click(screen.getByRole("button", { name: "Approve Diagnostics" }));

    await waitFor(() => {
      expect(screen.getByText(/Decision recorded. Status is RESOLVED./i)).toBeInTheDocument();
    });
    expect(screen.getByText("Diagnostics safe")).toBeInTheDocument();
  });

  it("retries detail fetch when Retry button in detail pane is clicked", async () => {
    let detailCalls = 0;
    mockFetch({
      "/healthz": () => new Response(JSON.stringify({ status: "ok", database: "up", llm_configured: false, langfuse_configured: false }), { status: 200 }),
      "/simulator/scenarios": () => new Response(JSON.stringify([]), { status: 200 }),
      "/incidents": () => new Response(JSON.stringify([sampleSummary]), { status: 200 }),
      "/incidents/1": () => {
        detailCalls += 1;
        if (detailCalls === 1) {
          return new Response(JSON.stringify({ detail: "Temporary detail error" }), { status: 500 });
        }
        return new Response(JSON.stringify(sampleDetail), { status: 200 });
      },
    });

    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByText("Temporary detail error")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/Prompt injection pattern detected/i)).toBeInTheDocument();
    expect(detailCalls).toBe(2);
  });
});
