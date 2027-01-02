import { useEffect, useState } from "react";
import { Activity, AlertOctagon, Clock, RefreshCw, ShieldAlert } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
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
  SeverityBadge,
  StatCard,
} from "../components/UI.jsx";

const RISK_COLORS = {
  Low: "#10b981",
  Medium: "#f59e0b",
  High: "#f97316",
  Critical: "#f43f5e",
};

export default function OverviewPage({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchOverview = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api.get("/dashboard/overview");
      setData(res.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOverview();
  }, []);

  if (loading && !data) return <LoadingState label="Loading SOC overview..." />;

  const kpis = data?.kpis || {
    total_events: 0,
    detected_threats: 0,
    anomalies_detected: 0,
    critical_incidents: 0,
    pending_approvals: 0,
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">
          Real-time telemetry aggregated from PostgreSQL, ML detections, and LangGraph workflows.
        </p>
        <button
          onClick={fetchOverview}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium bg-soc-panel border border-soc-border hover:border-sky-500/50 text-slate-200 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} />

      {/* KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="Total Security Events"
          value={kpis.total_events}
          subtitle="Normalized by Agent 1"
          icon={Activity}
          accent="text-sky-400"
        />
        <StatCard
          title="Detected Threats"
          value={kpis.detected_threats}
          subtitle={`${kpis.anomalies_detected} anomaly alerts`}
          icon={ShieldAlert}
          accent="text-orange-400"
        />
        <StatCard
          title="Critical Incidents"
          value={kpis.critical_incidents}
          subtitle={`${kpis.total_incidents || 0} total reports`}
          icon={AlertOctagon}
          accent="text-rose-400"
        />
        <StatCard
          title="Pending Approvals"
          value={kpis.pending_approvals}
          subtitle="Awaiting human lead decision"
          icon={Clock}
          accent="text-amber-400"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Threat Distribution by Class</h3>
          {data?.threat_distribution?.length > 0 ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.threat_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: 8,
                    color: "#f8fafc",
                  }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState
              title="No detections yet"
              description="Upload a CSV/JSON log file on Threat Detection to populate live charts."
            />
          )}
        </div>

        <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Risk Severity Breakdown</h3>
          {data?.risk_distribution?.some((r) => r.count > 0) ? (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={data.risk_distribution.filter((r) => r.count > 0)}
                  dataKey="count"
                  nameKey="level"
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={95}
                  paddingAngle={3}
                  label={({ level, count }) => `${level}: ${count}`}
                >
                  {data.risk_distribution
                    .filter((r) => r.count > 0)
                    .map((entry) => (
                      <Cell key={entry.level} fill={RISK_COLORS[entry.level] || "#64748b"} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: 8,
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState
              title="No risk assessments yet"
              description="Risk scores appear automatically after events run through Agent 5."
            />
          )}
        </div>
      </div>

      {/* Recent Alerts */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white">Recent Alerts</h3>
          <button
            onClick={() => onNavigate("detection")}
            className="text-xs text-sky-400 hover:text-sky-300 font-medium"
          >
            Go to Threat Detection →
          </button>
        </div>

        {data?.recent_alerts?.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="text-xs uppercase text-slate-400 border-b border-soc-border">
                  <th className="py-2.5 pr-4">Timestamp</th>
                  <th className="py-2.5 pr-4">Source → Target</th>
                  <th className="py-2.5 pr-4">Prediction</th>
                  <th className="py-2.5 pr-4">Confidence</th>
                  <th className="py-2.5">Anomaly Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.recent_alerts.map((alert) => (
                  <tr key={alert.detection_id} className="hover:bg-slate-800/40">
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-400">
                      {new Date(alert.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-200">
                      {alert.src_ip || "unknown"} → {alert.dst_ip || "unknown"}:{alert.dst_port ?? "-"}
                    </td>
                    <td className="py-2.5 pr-4">
                      <SeverityBadge value={alert.predicted_label} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-200">
                      {(alert.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="py-2.5 font-mono text-xs text-slate-200">
                      {(alert.anomaly_score * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No alerts recorded yet"
            description="Ingest an event or upload a CSV log to trigger the 6-agent pipeline."
          />
        )}
      </div>
    </div>
  );
}
