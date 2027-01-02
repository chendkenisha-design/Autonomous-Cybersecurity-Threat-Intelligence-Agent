import { useEffect, useState } from "react";
import { Activity, Cpu, Database, RefreshCw, Zap } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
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

export default function MLOpsPage() {
  const [models, setModels] = useState([]);
  const [llmops, setLlmops] = useState(null);
  const [ragEval, setRagEval] = useState(null);
  const [apiStats, setApiStats] = useState(null);
  const [drift, setDrift] = useState(null);
  const [driftLoading, setDriftLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadAll = async () => {
    setLoading(true);
    setError("");
    try {
      const [mRes, lRes, rRes, aRes] = await Promise.all([
        api.get("/mlops/models"),
        api.get("/mlops/llmops"),
        api.get("/mlops/rag-eval"),
        api.get("/mlops/api-stats"),
      ]);
      setModels(mRes.data);
      setLlmops(lRes.data);
      setRagEval(rRes.data);
      setApiStats(aRes.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const runDrift = async () => {
    setDriftLoading(true);
    setError("");
    try {
      const res = await api.post("/mlops/drift", { sample_limit: 200 });
      setDrift(res.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setDriftLoading(false);
    }
  };

  if (loading && !llmops) return <LoadingState label="Loading MLOps & LLMOps telemetry..." />;

  const activeModels = models.filter((m) => m.is_active);
  const chartModels = activeModels.map((m) => ({
    name: m.model_type.replace("_", " "),
    accuracy: Number(((m.metrics?.accuracy || 0) * 100).toFixed(2)),
    f1: Number((((m.metrics?.f1_macro ?? m.metrics?.f1) || 0) * 100).toFixed(2)),
    fpr: Number(((m.metrics?.false_positive_rate || 0) * 100).toFixed(2)),
  }));

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">
          Live model registry metrics, PSI/KS drift detection, RAG evaluation, and LangGraph execution traces.
        </p>
        <button
          onClick={loadAll}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs bg-soc-panel border border-soc-border text-slate-200 hover:border-slate-500"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} />

      {/* Top Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="Agent Executions"
          value={llmops?.total_agent_executions || 0}
          subtitle={`${((llmops?.error_rate || 0) * 100).toFixed(1)}% error rate`}
          icon={Cpu}
          accent="text-sky-400"
        />
        <StatCard
          title="Avg Agent Latency"
          value={`${(llmops?.avg_latency_ms || 0).toFixed(1)} ms`}
          subtitle={`${llmops?.total_tokens || 0} LLM tokens tracked`}
          icon={Zap}
          accent="text-amber-400"
        />
        <StatCard
          title="API Requests"
          value={apiStats?.total_requests || 0}
          subtitle={`Avg ${(apiStats?.avg_latency_ms || 0).toFixed(1)} ms`}
          icon={Activity}
          accent="text-emerald-400"
        />
        <StatCard
          title="RAG Eval Dataset"
          value={ragEval?.eval_dataset_size || 0}
          subtitle={ragEval?.report_available ? "RAGAS report loaded" : "Ready for Module 7"}
          icon={Database}
          accent="text-purple-400"
        />
      </div>

      {/* Model Comparison Chart */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">
          Active Model Comparison (% Accuracy, F1, False Positive Rate)
        </h3>
        {chartModels.length > 0 ? (
          <ResponsiveContainer width="100%" height={270}>
            <BarChart data={chartModels}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
              <Tooltip
                contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", borderRadius: 8 }}
              />
              <Legend />
              <Bar dataKey="accuracy" name="Accuracy %" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              <Bar dataKey="f1" name="F1 %" fill="#10b981" radius={[4, 4, 0, 0]} />
              <Bar dataKey="fpr" name="FPR %" fill="#f43f5e" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <EmptyState
            title="No registered models found"
            description="Train the ML pipeline (`python -m app.ml.train`) to register model versions."
          />
        )}
      </div>

      {/* Data Drift Panel */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Data Drift Monitoring (PSI + KS Test)</h3>
            <p className="text-xs text-slate-400">
              Compares incoming security events stored in DB against the training baseline.
            </p>
          </div>
          <button
            onClick={runDrift}
            disabled={driftLoading}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 disabled:opacity-50"
          >
            {driftLoading ? "Checking..." : "Run Drift Check"}
          </button>
        </div>

        {drift && (
          <div className="space-y-3 pt-2 border-t border-soc-border">
            <div className="flex flex-wrap items-center gap-3">
              <SeverityBadge value={drift.overall_status} />
              <span className="text-xs text-slate-300 font-mono">
                sample={drift.sample_size} | drift_ratio={(drift.drift_ratio * 100).toFixed(1)}%
              </span>
              <span className="text-xs text-slate-400">{drift.recommendation}</span>
            </div>
          </div>
        )}
      </div>

      {/* Model Registry Table */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Registered Model Versions</h3>
        {models.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="uppercase text-slate-400 border-b border-soc-border">
                  <th className="py-2.5 pr-4">Version</th>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Accuracy</th>
                  <th className="py-2.5 pr-4">F1</th>
                  <th className="py-2.5 pr-4">FPR</th>
                  <th className="py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {models.map((m) => (
                  <tr key={m.id}>
                    <td className="py-2.5 pr-4 text-white">{m.version}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{m.model_type}</td>
                    <td className="py-2.5 pr-4 text-slate-200">
                      {((m.metrics?.accuracy || 0) * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 pr-4 text-slate-200">
                      {(((m.metrics?.f1_macro ?? m.metrics?.f1) || 0) * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 pr-4 text-slate-200">
                      {((m.metrics?.false_positive_rate || 0) * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5">
                      <SeverityBadge value={m.is_active ? "approved" : "closed"} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">No model versions recorded yet.</p>
        )}
      </div>

      {/* RAG Eval Report */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-2">RAG & RAGAS Evaluation</h3>
        {ragEval?.report_available ? (
          <pre className="text-xs font-mono text-slate-300 bg-slate-900/70 p-4 rounded-lg overflow-x-auto">
            {JSON.stringify(ragEval.report, null, 2)}
          </pre>
        ) : (
          <p className="text-xs text-slate-400">
            {ragEval?.message || "RAGAS evaluation report will appear here after Module 7."}
          </p>
        )}
      </div>

      {/* Recent Agent Traces */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Recent Agent Execution Traces</h3>
        {llmops?.recent_traces?.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="uppercase text-slate-400 border-b border-soc-border">
                  <th className="py-2.5 pr-4">Time</th>
                  <th className="py-2.5 pr-4">Agent</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5 pr-4">Latency</th>
                  <th className="py-2.5 pr-4">Provider</th>
                  <th className="py-2.5">Tokens</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {llmops.recent_traces.map((t, idx) => (
                  <tr key={`${t.workflow_run_id}-${t.agent_name}-${idx}`}>
                    <td className="py-2 pr-4 text-slate-400 whitespace-nowrap">
                      {new Date(t.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2 pr-4 text-sky-300">{t.agent_name}</td>
                    <td className="py-2 pr-4">
                      <SeverityBadge value={t.status === "success" ? "approved" : "rejected"} />
                    </td>
                    <td className="py-2 pr-4 text-slate-200">{t.latency_ms} ms</td>
                    <td className="py-2 pr-4 text-slate-400">{t.llm_provider || "-"}</td>
                    <td className="py-2 text-slate-200">{t.total_tokens}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">
            Ingest an event or upload a CSV on Threat Detection to capture live LangGraph traces.
          </p>
        )}
      </div>
    </div>
  );
}
