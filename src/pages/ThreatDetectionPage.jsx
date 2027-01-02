import { useEffect, useState } from "react";
import { ChevronDown, ChevronUp, FileUp, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { api, getApiError } from "../api/client.js";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ScoreBar,
  SeverityBadge,
} from "../components/UI.jsx";

const DEMO_DDOS_EVENT = {
  src_ip: "192.168.10.50",
  dst_ip: "10.0.0.12",
  src_port: 54321,
  dst_port: 80,
  protocol: "TCP",
  "Flow Duration": 4500,
  "Total Fwd Packets": 220,
  "Total Backward Packets": 1,
  "Total Length of Fwd Packets": 26000,
  "Total Length of Bwd Packets": 60,
  "Flow Bytes/s": 5791111,
  "Flow Packets/s": 49111,
  "SYN Flag Count": 1,
  "ACK Flag Count": 0,
  "RST Flag Count": 0,
};

export default function ThreatDetectionPage() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [expandedId, setExpandedId] = useState(null);
  const [maliciousOnly, setMaliciousOnly] = useState(false);

  const loadEvents = async (onlyMalicious = maliciousOnly) => {
    setLoading(true);
    setError("");
    try {
      const res = await api.get("/events", { params: { limit: 50, malicious_only: onlyMalicious } });
      setEvents(res.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvents(maliciousOnly);
  }, [maliciousOnly]);

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError("");
    setUploadResult(null);
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await api.post("/events/upload?max_rows=20", formData, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setUploadResult(
        `Processed ${res.data.processed_count} events from ${res.data.filename} (${res.data.threats_detected} malicious).`
      );
      await loadEvents();
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  };

  const handleSimulateEvent = async () => {
    setError("");
    setUploadResult(null);
    setUploading(true);
    try {
      const res = await api.post("/events/ingest", {
        source_system: "ui_lab_simulation",
        event: DEMO_DDOS_EVENT,
      });
      setUploadResult(
        `Ran ${res.data.agent_steps.length} agents → ${res.data.detection?.predicted_label} (Risk: ${res.data.risk?.risk_level}).`
      );
      await loadEvents();
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Upload & Demo Controls */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-white">Upload Security Logs (CSV / JSON)</h3>
          <p className="text-xs text-slate-400 mt-1">
            Each uploaded event runs through Agent 1 (Normalization) → Agent 2 (RF + XGBoost + Isolation Forest) → Agents 3–6.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="cursor-pointer inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 transition-colors">
            <FileUp className="w-4 h-4" />
            {uploading ? "Analyzing..." : "Upload CSV / JSON"}
            <input
              type="file"
              accept=".csv,.json"
              disabled={uploading}
              onChange={handleFileUpload}
              className="hidden"
            />
          </label>
          <button
            onClick={handleSimulateEvent}
            disabled={uploading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5 text-sky-400" />
            Test Lab DDoS Event
          </button>
        </div>
      </div>

      {uploadResult && (
        <div className="bg-emerald-500/10 border border-emerald-500/40 text-emerald-200 px-4 py-3 rounded-lg text-sm">
          {uploadResult}
        </div>
      )}
      <ErrorBanner message={error} />

      {/* Filters */}
      <div className="flex items-center justify-between">
        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={maliciousOnly}
            onChange={(e) => setMaliciousOnly(e.target.checked)}
            className="rounded border-slate-600 bg-slate-900 accent-sky-500"
          />
          Show malicious detections only
        </label>
        <button
          onClick={() => loadEvents()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs bg-soc-panel border border-soc-border text-slate-300 hover:border-slate-500"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* Results Table */}
      {loading ? (
        <LoadingState />
      ) : events.length === 0 ? (
        <EmptyState
          title="No security events found"
          description="Upload a CIC-IDS2017 CSV sample or click 'Test Lab DDoS Event' above."
        />
      ) : (
        <div className="space-y-3">
          {events.map((ev) => {
            const det = ev.detection;
            const isOpen = expandedId === ev.event_id;
            const topFeatures = det?.explanation?.top_features || [];

            return (
              <div
                key={ev.event_id}
                className="bg-soc-panel border border-soc-border rounded-xl overflow-hidden"
              >
                <button
                  onClick={() => setExpandedId(isOpen ? null : ev.event_id)}
                  className="w-full px-5 py-4 text-left hover:bg-slate-800/40 flex flex-col lg:flex-row lg:items-center gap-4"
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <SeverityBadge value={det?.predicted_label || "PENDING"} />
                      {det?.is_anomaly && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] bg-purple-500/15 text-purple-300 border border-purple-500/40">
                          <ShieldAlert className="w-3 h-3" />
                          Anomaly
                        </span>
                      )}
                      <span className="font-mono text-xs text-slate-200">
                        {ev.src_ip || "unknown"} → {ev.dst_ip || "unknown"}:{ev.dst_port ?? "-"}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 font-mono">
                      {new Date(ev.event_timestamp).toLocaleString()} • {ev.source_system} • RF:{" "}
                      {det?.rf_prediction || "-"} • XGB: {det?.xgb_prediction || "-"}
                    </p>
                  </div>

                  <div className="w-44">
                    <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                      <span>Confidence</span>
                      <span className="font-mono text-slate-200">
                        {((det?.confidence || 0) * 100).toFixed(1)}%
                      </span>
                    </div>
                    <ScoreBar
                      value={(det?.confidence || 0) * 100}
                      colorClass={det?.is_malicious ? "bg-rose-400" : "bg-emerald-400"}
                    />
                  </div>

                  <div className="w-44">
                    <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                      <span>Anomaly</span>
                      <span className="font-mono text-slate-200">
                        {((det?.anomaly_score || 0) * 100).toFixed(1)}%
                      </span>
                    </div>
                    <ScoreBar value={(det?.anomaly_score || 0) * 100} colorClass="bg-amber-400" />
                  </div>

                  {isOpen ? (
                    <ChevronUp className="w-4 h-4 text-slate-400 shrink-0" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                  )}
                </button>

                {isOpen && (
                  <div className="px-5 py-4 bg-slate-900/70 border-t border-soc-border">
                    <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
                      Model Prediction Explanation ({det?.explanation?.method || "n/a"})
                    </h4>
                    {topFeatures.length > 0 ? (
                      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                        {topFeatures.map((f) => (
                          <div
                            key={f.feature}
                            className="bg-soc-panel border border-slate-800 rounded-lg p-3 text-xs"
                          >
                            <p className="font-medium text-sky-300">{f.feature}</p>
                            <p className="font-mono text-slate-300 mt-1">
                              val={f.value} | benign_avg={f.benign_mean}
                            </p>
                            <p className="text-slate-400 mt-0.5">
                              z={f.z_score} ({f.direction})
                            </p>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">
                        {det?.explanation?.error || "No feature attributions recorded for this detection."}
                      </p>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
