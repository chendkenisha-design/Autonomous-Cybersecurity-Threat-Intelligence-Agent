import { useEffect, useState } from "react";
import { Check, FileText, Lock, RefreshCw, ScrollText, X } from "lucide-react";
import { api, getApiError } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  SeverityBadge,
} from "../components/UI.jsx";

export default function IncidentResponsePage() {
  const { canApprove, user } = useAuth();
  const [tab, setTab] = useState("incidents");
  const [incidents, setIncidents] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [actionMsg, setActionMsg] = useState("");
  const [busyId, setBusyId] = useState(null);

  const loadData = async () => {
    setLoading(true);
    setError("");
    try {
      const [incRes, logRes] = await Promise.all([
        api.get("/incidents"),
        api.get("/audit-logs", { params: { limit: 100 } }),
      ]);
      setIncidents(incRes.data);
      setAuditLogs(logRes.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleDecision = async (approvalId, decision) => {
    setBusyId(approvalId);
    setError("");
    setActionMsg("");
    try {
      const res = await api.post(`/approvals/${approvalId}/decision`, {
        decision,
        analyst_notes: `${decision} via SOC Dashboard by ${user?.email}`,
      });
      setActionMsg(
        `Action ${res.data.decision}: ${res.data.execution_result?.message || "Recorded safely."}`
      );
      await loadData();
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-2 bg-soc-panel p-1 rounded-lg border border-soc-border">
          <button
            onClick={() => setTab("incidents")}
            className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-medium ${
              tab === "incidents"
                ? "bg-sky-500/20 text-sky-300 border border-sky-500/30"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            Reports & Approvals ({incidents.length})
          </button>
          <button
            onClick={() => setTab("audit")}
            className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-medium ${
              tab === "audit"
                ? "bg-sky-500/20 text-sky-300 border border-sky-500/30"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <ScrollText className="w-3.5 h-3.5" />
            Audit Log ({auditLogs.length})
          </button>
        </div>

        <button
          onClick={loadData}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs bg-soc-panel border border-soc-border text-slate-300 hover:border-slate-500"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {!canApprove && tab === "incidents" && (
        <div className="flex items-center gap-2 bg-amber-500/10 border border-amber-500/30 text-amber-200 px-4 py-2.5 rounded-lg text-xs">
          <Lock className="w-4 h-4 text-amber-400 shrink-0" />
          Signed in as <span className="font-mono">{user?.role}</span>. Only{" "}
          <span className="font-mono">lead</span> or <span className="font-mono">admin</span>{" "}
          accounts can approve/reject simulated containment actions.
        </div>
      )}

      {actionMsg && (
        <div className="bg-emerald-500/10 border border-emerald-500/40 text-emerald-200 px-4 py-3 rounded-lg text-sm">
          {actionMsg}
        </div>
      )}
      <ErrorBanner message={error} />

      {loading ? (
        <LoadingState />
      ) : tab === "incidents" ? (
        incidents.length === 0 ? (
          <EmptyState
            title="No incident reports yet"
            description="Agent 6 generates structured reports and HITL approval requests after risk assessment."
          />
        ) : (
          <div className="space-y-4">
            {incidents.map((inc) => (
              <div
                key={inc.id}
                className="bg-soc-panel border border-soc-border rounded-xl p-5 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-base font-semibold text-white">{inc.title}</h3>
                    <p className="text-xs text-slate-400 mt-1">{inc.executive_summary}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge value={inc.status} />
                    {inc.simulation_mode && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                        SIMULATED
                      </span>
                    )}
                  </div>
                </div>

                {/* Approvals Queue */}
                {inc.approvals?.length > 0 && (
                  <div className="space-y-2 pt-2 border-t border-soc-border">
                    <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
                      Human-in-the-Loop Containment Approvals
                    </h4>
                    {inc.approvals.map((app) => (
                      <div
                        key={app.id}
                        className="bg-slate-900/80 border border-slate-800 rounded-lg p-3.5 flex flex-col md:flex-row md:items-center md:justify-between gap-3"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-mono text-xs font-semibold text-sky-300">
                              {app.action_type}
                            </span>
                            <span className="text-xs text-slate-400">on</span>
                            <span className="font-mono text-xs text-white">
                              {app.target_identifier}
                            </span>
                            <SeverityBadge value={app.decision} />
                          </div>
                          <p className="text-xs text-slate-400">{app.action_description}</p>
                          {app.execution_result?.message && (
                            <p className="text-[11px] text-emerald-300 font-mono">
                              Result: {app.execution_result.message}
                            </p>
                          )}
                        </div>

                        {app.decision === "pending" && (
                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              disabled={!canApprove || busyId === app.id}
                              onClick={() => handleDecision(app.id, "approved")}
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 disabled:opacity-40"
                            >
                              <Check className="w-3.5 h-3.5" />
                              Approve
                            </button>
                            <button
                              disabled={!canApprove || busyId === app.id}
                              onClick={() => handleDecision(app.id, "rejected")}
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 disabled:opacity-40"
                            >
                              <X className="w-3.5 h-3.5" />
                              Reject
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                <details className="bg-slate-900/50 border border-slate-800 rounded-lg">
                  <summary className="px-4 py-2.5 text-xs font-medium text-slate-300 cursor-pointer hover:text-white">
                    View Full Markdown Incident Report
                  </summary>
                  <pre className="px-4 pb-4 pt-1 text-xs text-slate-300 whitespace-pre-wrap font-mono leading-relaxed">
                    {inc.report_markdown}
                  </pre>
                </details>
              </div>
            ))}
          </div>
        )
      ) : (
        <div className="bg-soc-panel border border-soc-border rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="uppercase text-slate-400 border-b border-soc-border bg-slate-900/70">
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">Actor</th>
                  <th className="py-3 px-4">Action</th>
                  <th className="py-3 px-4">Entity</th>
                  <th className="py-3 px-4">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 text-sky-300">
                      {log.actor_agent || log.actor_user_id?.slice(0, 8) || "system"}
                    </td>
                    <td className="py-2.5 px-4 text-white">{log.action}</td>
                    <td className="py-2.5 px-4 text-slate-300">{log.entity_type}</td>
                    <td className="py-2.5 px-4">
                      <SeverityBadge value={log.outcome === "success" ? "approved" : "rejected"} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
