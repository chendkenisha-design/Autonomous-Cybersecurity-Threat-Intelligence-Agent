import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Link2, ShieldAlert } from "lucide-react";
import { api, getApiError } from "../api/client.js";
import { EmptyState, ErrorBanner, LoadingState, SeverityBadge } from "../components/UI.jsx";

export default function InvestigationPage() {
  const [items, setItems] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setLoading(true);
    api
      .get("/investigations")
      .then((res) => {
        setItems(res.data);
        if (res.data.length > 0) setSelectedId(res.data[0].id);
      })
      .catch((err) => setError(getApiError(err)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingState label="Loading AI investigations..." />;

  const active = items.find((i) => i.id === selectedId) || items[0];

  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      {items.length === 0 ? (
        <EmptyState
          title="No investigations yet"
          description="Agent 3 generates correlated investigations when suspicious or anomalous events are detected."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* List */}
          <div className="space-y-2.5 lg:col-span-1 max-h-[75vh] overflow-y-auto pr-1">
            {items.map((inv) => (
              <button
                key={inv.id}
                onClick={() => setSelectedId(inv.id)}
                className={`w-full text-left p-4 rounded-xl border transition-all ${
                  active?.id === inv.id
                    ? "bg-sky-500/10 border-sky-500/50"
                    : "bg-soc-panel border-soc-border hover:border-slate-600"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge value={inv.detection?.predicted_label || "UNKNOWN"} />
                  <span className="text-[11px] font-mono text-slate-400">
                    {inv.correlated_event_ids?.length || 1} event(s)
                  </span>
                </div>
                <p className="text-sm font-medium text-white mt-2 line-clamp-2">
                  {inv.suspected_attack_pattern || "Investigation"}
                </p>
                <p className="text-[11px] text-slate-400 mt-1 font-mono">
                  {new Date(inv.created_at).toLocaleString()}
                </p>
              </button>
            ))}
          </div>

          {/* Detail */}
          {active && (
            <div className="lg:col-span-2 bg-soc-panel border border-soc-border rounded-xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-soc-border pb-4">
                <div>
                  <h3 className="text-lg font-semibold text-white">
                    {active.suspected_attack_pattern}
                  </h3>
                  <p className="text-xs text-slate-400 font-mono mt-1">
                    Investigation ID: {active.id} • Latency: {active.latency_ms ?? 0} ms
                  </p>
                </div>
                <SeverityBadge value={active.detection?.predicted_label || "UNKNOWN"} />
              </div>

              {active.prompt_injection_flagged && (
                <div className="flex items-center gap-2 bg-rose-500/10 border border-rose-500/40 text-rose-200 px-4 py-2.5 rounded-lg text-xs">
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                  Prompt-injection pattern detected in raw log payload and quarantined before LLM reasoning.
                </div>
              )}

              <div>
                <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
                  Agent 3 Investigation Summary
                </h4>
                <p className="text-sm text-slate-200 leading-relaxed bg-slate-900/70 border border-slate-800 rounded-lg p-4">
                  {active.summary}
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-emerald-500/5 border border-emerald-500/30 rounded-lg p-4">
                  <h4 className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5 mb-2">
                    <CheckCircle2 className="w-4 h-4" />
                    Verified Evidence
                  </h4>
                  <ul className="space-y-1.5 text-xs text-slate-200 list-disc pl-4">
                    {(active.verified_evidence || []).map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>

                <div className="bg-amber-500/5 border border-amber-500/30 rounded-lg p-4">
                  <h4 className="text-xs font-semibold text-amber-300 flex items-center gap-1.5 mb-2">
                    <AlertTriangle className="w-4 h-4" />
                    AI-Generated Hypotheses
                  </h4>
                  {active.ai_hypotheses?.length > 0 ? (
                    <ul className="space-y-1.5 text-xs text-slate-200 list-disc pl-4">
                      {active.ai_hypotheses.map((line, i) => (
                        <li key={i}>{line}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-400">No speculative hypotheses recorded.</p>
                  )}
                </div>
              </div>

              <div>
                <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2 flex items-center gap-1.5">
                  <Link2 className="w-3.5 h-3.5" />
                  Correlated Events ({active.correlated_event_ids?.length || 0})
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {(active.correlated_event_ids || []).map((eid) => (
                    <span
                      key={eid}
                      className="px-2 py-1 rounded bg-slate-900 border border-slate-700 font-mono text-[11px] text-slate-300"
                    >
                      {eid.slice(0, 8)}…
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
                  Linked RAG Threat Intelligence Citations ({active.intel_references?.length || 0})
                </h4>
                {active.intel_references?.length > 0 ? (
                  <div className="space-y-2">
                    {active.intel_references.map((ref) => (
                      <div
                        key={ref.id}
                        className="bg-slate-900/70 border border-slate-800 rounded-lg p-3 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sky-300">
                            {ref.source_name} — {ref.document_title}
                            {ref.mitre_technique_id ? ` (${ref.mitre_technique_id})` : ""}
                          </span>
                          <span className="font-mono text-slate-400">
                            score={ref.rerank_score?.toFixed(2)}
                          </span>
                        </div>
                        <p className="text-slate-300 mt-1.5 leading-relaxed">{ref.excerpt}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-400">No RAG citations linked to this event.</p>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
