import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, getApiError } from "../api/client.js";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ScoreBar,
  SeverityBadge,
} from "../components/UI.jsx";

const FACTOR_LABELS = {
  attack_base_severity_pts: "Attack Base Severity",
  ml_confidence_pts: "ML Confidence",
  anomaly_score_pts: "Anomaly Score",
  event_correlation_pts: "Event Correlation",
  verified_intel_pts: "Verified Intel",
  prompt_injection_bonus_pts: "Prompt-Injection Bonus",
};

const SCORE_COLORS = {
  Critical: "bg-rose-500",
  High: "bg-orange-500",
  Medium: "bg-amber-400",
  Low: "bg-emerald-400",
};

export default function RiskAssessmentPage() {
  const [risks, setRisks] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get("/risks")
      .then((res) => {
        setRisks(res.data);
        if (res.data.length > 0) setSelectedId(res.data[0].id);
      })
      .catch((err) => setError(getApiError(err)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingState label="Loading risk assessments..." />;

  const active = risks.find((r) => r.id === selectedId) || risks[0];
  const chartData = active
    ? Object.entries(FACTOR_LABELS).map(([key, label]) => ({
        factor: label,
        points: Number(active.factor_breakdown?.[key] || 0),
      }))
    : [];

  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      {risks.length === 0 ? (
        <EmptyState
          title="No risk assessments yet"
          description="Agent 5 scores every analyzed security event from 0 to 100 across 6 transparent risk factors."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="space-y-2.5 max-h-[75vh] overflow-y-auto pr-1">
            {risks.map((r) => (
              <button
                key={r.id}
                onClick={() => setSelectedId(r.id)}
                className={`w-full text-left p-4 rounded-xl border transition-all ${
                  active?.id === r.id
                    ? "bg-sky-500/10 border-sky-500/50"
                    : "bg-soc-panel border-soc-border hover:border-slate-600"
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <SeverityBadge value={r.risk_level} />
                  <span className="font-mono text-sm font-semibold text-white">
                    {r.risk_score.toFixed(1)} / 100
                  </span>
                </div>
                <ScoreBar
                  value={r.risk_score}
                  colorClass={SCORE_COLORS[r.risk_level] || "bg-sky-400"}
                />
                <p className="text-[11px] text-slate-400 font-mono mt-2">
                  {new Date(r.created_at).toLocaleString()}
                </p>
              </button>
            ))}
          </div>

          {active && (
            <div className="lg:col-span-2 bg-soc-panel border border-soc-border rounded-xl p-6 space-y-6">
              <div className="flex items-center justify-between border-b border-soc-border pb-4">
                <div>
                  <h3 className="text-lg font-semibold text-white">Risk Score Breakdown</h3>
                  <p className="text-xs text-slate-400 font-mono mt-0.5">
                    Assessment ID: {active.id}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-3xl font-bold font-mono text-white">
                    {active.risk_score.toFixed(1)}
                    <span className="text-sm text-slate-400 font-normal"> / 100</span>
                  </p>
                  <SeverityBadge value={active.risk_level} />
                </div>
              </div>

              <div>
                <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
                  Agent 5 Rationale
                </h4>
                <p className="text-sm text-slate-200 bg-slate-900/70 border border-slate-800 rounded-lg p-4 leading-relaxed">
                  {active.rationale}
                </p>
              </div>

              <div>
                <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-3">
                  Factor Contributions (Points)
                </h4>
                <ResponsiveContainer width="100%" height={280}>
                  <BarChart data={chartData} layout="vertical" margin={{ left: 30 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" domain={[0, 35]} stroke="#94a3b8" fontSize={12} />
                    <YAxis dataKey="factor" type="category" width={150} stroke="#cbd5e1" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        borderRadius: 8,
                      }}
                    />
                    <Bar dataKey="points" fill="#38bdf8" radius={[0, 6, 6, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
