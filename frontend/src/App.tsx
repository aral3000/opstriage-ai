import { useCallback, useEffect, useState } from "react";
import {
  fetchHealth,
  fetchIncidentDetail,
  fetchIncidents,
  fetchRunbooks,
  fetchScenarios,
  getApiSecret,
  setApiSecret,
  submitDecision,
  triggerScenario,
} from "./api";
import type {
  DecisionType,
  HealthResponse,
  IncidentDetail,
  IncidentSummary,
  Runbook,
  SimulatorScenario,
} from "./types";

function severityClass(severity: string): string {
  if (severity === "P1") return "status-tag status-danger";
  if (severity === "P2") return "status-tag status-warn";
  return "status-tag";
}

function statusClass(status: string): string {
  if (status === "RESOLVED" || status === "OK" || status === "HIT") return "status-tag status-ok";
  if (status === "REJECTED" || status === "BLOCKED" || status === "FLAGGED") return "status-tag status-danger";
  if (status === "AWAITING_APPROVAL" || status === "FALLBACK") return "status-tag status-warn";
  return "status-tag";
}

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [scenarios, setScenarios] = useState<SimulatorScenario[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<string>("");
  const [forceUnique, setForceUnique] = useState<boolean>(false);
  const [simulating, setSimulating] = useState<boolean>(false);

  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [listLoading, setListLoading] = useState<boolean>(true);
  const [listError, setListError] = useState<string>("");

  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detailRefresh, setDetailRefresh] = useState<number>(0);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string>("");

  const [reviewer, setReviewer] = useState<string>("");
  const [decisionNote, setDecisionNote] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [formError, setFormError] = useState<string>("");
  const [authNeeded, setAuthNeeded] = useState<boolean>(false);
  const [apiSecret, setApiSecretInput] = useState<string>(() => getApiSecret());

  const [notice, setNotice] = useState<string>("");
  const [showRunbooks, setShowRunbooks] = useState<boolean>(false);
  const [runbooks, setRunbooks] = useState<Runbook[]>([]);
  const [runbooksError, setRunbooksError] = useState<string>("");

  const loadIncidents = useCallback(async () => {
    setListLoading(true);
    setListError("");
    try {
      const items = await fetchIncidents(statusFilter || undefined, severityFilter || undefined);
      setIncidents(items);
      if (items.length > 0) {
        setSelectedId((prev) => (prev !== null && items.some((i) => i.id === prev) ? prev : items[0].id));
      } else {
        setSelectedId(null);
        setDetail(null);
      }
    } catch (err) {
      setListError(err instanceof Error ? err.message : "Failed to load incidents.");
    } finally {
      setListLoading(false);
    }
  }, [statusFilter, severityFilter]);

  const loadBootstrap = useCallback(async () => {
    try {
      const [h, s] = await Promise.all([fetchHealth(), fetchScenarios()]);
      setHealth(h);
      setScenarios(s);
      if (s.length > 0) setSelectedScenario((prev) => prev || s[0].id);
    } catch {
      setHealth({ status: "degraded", database: "down", llm_configured: false, langfuse_configured: false });
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  useEffect(() => {
    if (selectedId === null) return;
    let active = true;
    setDetailLoading(true);
    setDetailError("");
    setFormError("");
    fetchIncidentDetail(selectedId)
      .then((data) => {
        if (active) setDetail(data);
      })
      .catch((err) => {
        if (active) setDetailError(err instanceof Error ? err.message : "Failed to load incident details.");
      })
      .finally(() => {
        if (active) setDetailLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId, detailRefresh]);

  useEffect(() => {
    if (!showRunbooks) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShowRunbooks(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showRunbooks]);

  async function handleToggleRunbooks() {
    const next = !showRunbooks;
    setShowRunbooks(next);
    if (next && runbooks.length === 0) {
      setRunbooksError("");
      try {
        setRunbooks(await fetchRunbooks());
      } catch (err) {
        setRunbooksError(err instanceof Error ? err.message : "Failed to load runbooks.");
      }
    }
  }

  async function handleSimulate() {
    if (!selectedScenario) return;
    setSimulating(true);
    setNotice("");
    setListError("");
    try {
      const res = await triggerScenario(selectedScenario, forceUnique);
      setNotice(
        res.deduplicated
          ? `Duplicate alert deduplicated on incident #${res.incident.id} (occurrences: ${res.incident.occurrence_count}).`
          : `Incident #${res.incident.id} ingested and triaged (${res.incident.severity}).`
      );
      await loadIncidents();
      setSelectedId(res.incident.id);
      setDetail(res.incident);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to trigger simulated alert.";
      if (msg.toLowerCase().includes("webhook secret")) setAuthNeeded(true);
      setListError(msg);
    } finally {
      setSimulating(false);
    }
  }

  async function handleDecision(decision: DecisionType) {
    if (!detail) return;
    const trimmedReviewer = reviewer.trim();
    if (trimmedReviewer.length < 2) {
      setFormError("Enter a reviewer name (at least 2 characters) before recording a decision.");
      return;
    }
    setSubmitting(true);
    setFormError("");
    setNotice("");
    try {
      const updated = await submitDecision(detail.id, trimmedReviewer, decision, decisionNote.trim());
      setDetail(updated);
      setDecisionNote("");
      setNotice(`Incident #${updated.id} marked ${updated.status} by ${trimmedReviewer}.`);
      await loadIncidents();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to submit decision.";
      if (msg.toLowerCase().includes("webhook secret")) setAuthNeeded(true);
      setFormError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  const latestRun = detail && detail.runs.length > 0 ? detail.runs[detail.runs.length - 1] : null;
  const redactionEntries = detail ? Object.entries(detail.redaction_counts) : [];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>OpsTriage AI</h1>
          <p className="brand-subtitle">Incident triage console (draft without direction)</p>
        </div>
        <div className="topbar-controls">
          <div className="health-list" aria-label="Service health">
            <span className={health?.database === "up" ? "status-tag status-ok" : "status-tag status-danger"}>
              DB: {health?.database === "up" ? "Up" : health ? "Down" : "Checking"}
            </span>
            <span className="status-tag">
              Mode: {health?.llm_configured ? "Gemini API" : "Rule-based fallback"}
            </span>
            <span className="status-tag">
              Trace: {health?.langfuse_configured ? "Langfuse" : "Postgres"}
            </span>
          </div>
          <button
            type="button"
            className="btn"
            aria-expanded={showRunbooks}
            onClick={() => void handleToggleRunbooks()}
          >
            {showRunbooks ? "Close Runbooks" : "Runbooks"}
          </button>
        </div>
      </header>

      <section className="simulator-bar" aria-label="Alert simulator">
        <div className="field field-grow">
          <label htmlFor="scenario-select">Simulated alert scenario</label>
          <select
            id="scenario-select"
            value={selectedScenario}
            onChange={(e) => setSelectedScenario(e.target.value)}
            disabled={scenarios.length === 0 || simulating}
          >
            {scenarios.length === 0 ? (
              <option value="">No scenarios loaded</option>
            ) : (
              scenarios.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label} ({s.service})
                </option>
              ))
            )}
          </select>
        </div>
        <label className="checkbox-label" htmlFor="unique-toggle">
          <input
            id="unique-toggle"
            type="checkbox"
            checked={forceUnique}
            onChange={(e) => setForceUnique(e.target.checked)}
          />
          New fingerprint (skip dedup)
        </label>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => void handleSimulate()}
          disabled={!selectedScenario || simulating}
        >
          {simulating ? "Running triage..." : "Simulate Alert"}
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => {
            void loadBootstrap();
            void loadIncidents();
          }}
        >
          Refresh
        </button>
      </section>

      {authNeeded && (
        <div className="banner banner-warn" role="alert">
          <div className="field" style={{ flex: "1 1 260px" }}>
            <label htmlFor="api-secret-input">API write secret required (stored in session only)</label>
            <input
              id="api-secret-input"
              type="password"
              value={apiSecret}
              onChange={(e) => {
                setApiSecretInput(e.target.value);
                setApiSecret(e.target.value);
              }}
              placeholder="Paste X-Webhook-Secret"
            />
          </div>
          <button type="button" className="btn" onClick={() => setAuthNeeded(false)}>
            Save &amp; Hide
          </button>
        </div>
      )}

      {notice && (
        <div className="banner banner-info" role="status">
          <span>{notice}</span>
          <button type="button" className="btn" onClick={() => setNotice("")}>
            Dismiss
          </button>
        </div>
      )}

      {showRunbooks && (
        <section className="panel runbooks-drawer" aria-label="Seeded SRE runbooks">
          <div className="panel-head">
            <h2>Runbook Catalog ({runbooks.length})</h2>
            <button type="button" className="btn" onClick={() => setShowRunbooks(false)}>
              Close
            </button>
          </div>
          {runbooksError ? (
            <div className="banner banner-error" role="alert">
              <span>{runbooksError}</span>
            </div>
          ) : runbooks.length === 0 ? (
            <div className="state-box">Loading runbooks...</div>
          ) : (
            <div className="runbook-list">
              {runbooks.map((rb) => (
                <article key={rb.id} className="runbook-item">
                  <h3>{rb.title}</h3>
                  <div className="meta-row">
                    <span className={severityClass(rb.severity_hint)}>{rb.severity_hint}</span>
                    <span>{rb.service}</span>
                  </div>
                  <p>{rb.remediation_notes}</p>
                </article>
              ))}
            </div>
          )}
        </section>
      )}

      <main className="workspace">
        <section className="panel" aria-label="Incident queue">
          <div className="panel-head">
            <h2>Incident Queue ({incidents.length})</h2>
          </div>
          <div className="filters">
            <div className="field">
              <label htmlFor="status-filter">Status</label>
              <select
                id="status-filter"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="">All</option>
                <option value="AWAITING_APPROVAL">Awaiting approval</option>
                <option value="RESOLVED">Resolved</option>
                <option value="REJECTED">Rejected</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="severity-filter">Severity</label>
              <select
                id="severity-filter"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="">All</option>
                <option value="P1">P1</option>
                <option value="P2">P2</option>
                <option value="P3">P3</option>
              </select>
            </div>
          </div>

          {listLoading ? (
            <div className="state-box" role="status">
              Loading incidents...
            </div>
          ) : listError ? (
            <div className="state-box" role="alert">
              <p>{listError}</p>
              <button type="button" className="btn" onClick={() => void loadIncidents()}>
                Retry
              </button>
            </div>
          ) : incidents.length === 0 ? (
            <div className="state-box">
              <p>No incidents match the current filter. Trigger a simulated alert above to start triage.</p>
            </div>
          ) : (
            <ul className="queue-list">
              {incidents.map((item) => (
                <li key={item.id} className="queue-item">
                  <button
                    type="button"
                    className="queue-btn"
                    aria-pressed={selectedId === item.id}
                    onClick={() => setSelectedId(item.id)}
                  >
                    <div className="queue-meta">
                      <span className={severityClass(item.severity)}>{item.severity}</span>
                      <span className={statusClass(item.status)}>{item.status}</span>
                      <span>{item.service}</span>
                      <span>x{item.occurrence_count}</span>
                    </div>
                    <div className="queue-title">{item.title}</div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel" aria-label="Incident details">
          {detailLoading ? (
            <div className="state-box" role="status">
              Loading incident details...
            </div>
          ) : detailError ? (
            <div className="state-box" role="alert">
              <p>{detailError}</p>
              {selectedId !== null && (
                <button type="button" className="btn" onClick={() => setDetailRefresh((n) => n + 1)}>
                  Retry
                </button>
              )}
            </div>
          ) : !detail ? (
            <div className="state-box">
              <p>Select an incident from the queue to inspect redacted logs, tool traces, and approval controls.</p>
            </div>
          ) : (
            <div className="detail-body">
              <div className="detail-header">
                <h2>
                  #{detail.id}: {detail.title}
                </h2>
                <div className="meta-row">
                  <span className={severityClass(detail.severity)}>{detail.severity}</span>
                  <span className={statusClass(detail.status)}>{detail.status}</span>
                  <span>Service: {detail.service}</span>
                  <span>Source: {detail.source}</span>
                  <span>Occurrences: {detail.occurrence_count}</span>
                  {detail.matched_runbook_slug && <span>Runbook: {detail.matched_runbook_slug}</span>}
                </div>
              </div>

              {detail.prompt_injection_flagged && (
                <div className="banner banner-warn" role="alert" style={{ margin: 0 }}>
                  <span>
                    Prompt injection pattern detected in raw log ({detail.injection_matches.join(", ")}). Payload was
                    isolated inside untrusted delimiters before triage.
                  </span>
                </div>
              )}

              <div className="section-block">
                <h3>Triage Summary &amp; Root Cause Hypothesis</h3>
                <p>{detail.summary}</p>
                <p>
                  <strong>Hypothesis:</strong> {detail.root_cause_hypothesis}
                </p>
              </div>

              <div className="section-block">
                <h3>Redacted Log Payload</h3>
                {redactionEntries.length > 0 && (
                  <div className="meta-row" style={{ marginBottom: 8 }}>
                    {redactionEntries.map(([kind, count]) => (
                      <span key={kind} className="status-tag status-accent">
                        Redacted {kind}: {count}
                      </span>
                    ))}
                  </div>
                )}
                <pre className="mono-box">{detail.redacted_log}</pre>
              </div>

              <div className="section-block">
                <h3>Diagnostic Commands (Read-Only Allowlist)</h3>
                {detail.suggested_commands.length === 0 ? (
                  <p>No safe read-only commands suggested.</p>
                ) : (
                  <ul className="cmd-list">
                    {detail.suggested_commands.map((cmd) => (
                      <li key={cmd} className="cmd-item">
                        {cmd}
                      </li>
                    ))}
                  </ul>
                )}
                {detail.blocked_commands.length > 0 && (
                  <div style={{ marginTop: 10 }}>
                    <h3>Blocked Commands (Output Guardrail)</h3>
                    <ul className="cmd-list">
                      {detail.blocked_commands.map((cmd) => (
                        <li key={cmd} className="cmd-item cmd-blocked">
                          {cmd}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              {latestRun && (
                <div className="section-block">
                  <h3>Agent Execution Trace</h3>
                  <div className="meta-row" style={{ marginBottom: 8 }}>
                    <span>Trace ID: {latestRun.trace_id}</span>
                    <span>Model: {latestRun.model_used}</span>
                    <span>Mode: {latestRun.mode}</span>
                    <span>
                      Tokens: {latestRun.input_tokens} in / {latestRun.output_tokens} out
                    </span>
                    <span>Latency: {latestRun.latency_ms} ms</span>
                  </div>
                  {latestRun.fallback_reason && (
                    <p style={{ fontSize: 12 }}>Fallback note: {latestRun.fallback_reason}</p>
                  )}
                  <div className="table-wrap">
                    <table>
                      <caption className="sr-only">Agent execution trace steps</caption>
                      <thead>
                        <tr>
                          <th scope="col">Step</th>
                          <th scope="col">Tool</th>
                          <th scope="col">Status</th>
                          <th scope="col">Latency</th>
                          <th scope="col">Output</th>
                        </tr>
                      </thead>
                      <tbody>
                        {latestRun.tool_calls.map((tc) => (
                          <tr key={tc.id}>
                            <td className="nowrap-cell">{tc.step_order}</td>
                            <td className="nowrap-cell">{tc.tool_name}</td>
                            <td className="nowrap-cell">
                              <span className={statusClass(tc.status)}>{tc.status}</span>
                            </td>
                            <td className="nowrap-cell">{tc.latency_ms} ms</td>
                            <td>{tc.output_summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="section-block">
                <h3>Post-Mortem Draft</h3>
                <pre className="mono-box">{detail.post_mortem_draft}</pre>
              </div>

              <div className="section-block">
                <h3>Human-in-the-Loop Decision</h3>
                {detail.status === "AWAITING_APPROVAL" ? (
                  <form
                    className="decision-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void handleDecision("APPROVED");
                    }}
                  >
                    <div className="field">
                      <label htmlFor="reviewer-input">Reviewer name</label>
                      <input
                        id="reviewer-input"
                        type="text"
                        placeholder="e.g. aral"
                        value={reviewer}
                        onChange={(e) => setReviewer(e.target.value)}
                        disabled={submitting}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="note-input">Decision note (optional)</label>
                      <textarea
                        id="note-input"
                        placeholder="Record context for the audit trail"
                        value={decisionNote}
                        onChange={(e) => setDecisionNote(e.target.value)}
                        disabled={submitting}
                      />
                    </div>
                    {formError && (
                      <div className="validation-msg" role="alert">
                        {formError}
                      </div>
                    )}
                    <div className="decision-actions">
                      <button type="submit" className="btn btn-primary" disabled={submitting}>
                        {submitting ? "Saving..." : "Approve Diagnostics"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={submitting}
                        onClick={() => void handleDecision("REJECTED")}
                      >
                        Reject Recommendation
                      </button>
                    </div>
                  </form>
                ) : (
                  <p>Decision recorded. Status is {detail.status}.</p>
                )}

                {detail.approvals.length > 0 && (
                  <div className="table-wrap" style={{ marginTop: 12 }}>
                    <table>
                      <caption className="sr-only">Human-in-the-loop approval audit log</caption>
                      <thead>
                        <tr>
                          <th scope="col">Reviewer</th>
                          <th scope="col">Decision</th>
                          <th scope="col">Transition</th>
                          <th scope="col">Note</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.approvals.map((a) => (
                          <tr key={a.id}>
                            <td>{a.reviewer}</td>
                            <td>
                              <span className={statusClass(a.decision)}>{a.decision}</span>
                            </td>
                            <td>
                              {a.previous_status} to {a.new_status}
                            </td>
                            <td>{a.note || "None"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      </main>

      <footer className="footer">
        <span>OpsTriage AI: read-only diagnostic suggestions only, no automated shell execution.</span>
        <span>PostgreSQL state + structured JSON logs + HITL audit trail.</span>
      </footer>
    </div>
  );
}
