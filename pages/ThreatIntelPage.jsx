import { useEffect, useState } from "react";
import { BookOpen, CheckCircle2, Database, ExternalLink, Search, ShieldAlert } from "lucide-react";
import { api, getApiError } from "../api/client.js";
import { ErrorBanner } from "../components/UI.jsx";

const SOURCES = ["", "MITRE ATT&CK", "NIST", "CISA", "SOC IR Playbook"];

export default function ThreatIntelPage() {
  const [query, setQuery] = useState("MITRE T1498 DDoS mitigation and rate limiting");
  const [sourceFilter, setSourceFilter] = useState("");
  const [stats, setStats] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get("/intel/stats")
      .then((res) => setStats(res.data))
      .catch(() => {});
  }, []);

  const handleSearch = async (e) => {
    e?.preventDefault();
    if (!query.trim()) return;
    setLoading(true);
    setError("");
    try {
      const res = await api.post("/intel/search", {
        query: query.trim(),
        top_k: 5,
        source_filter: sourceFilter || null,
        synthesize: true,
      });
      setResult(res.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* KB Stats Banner */}
      <div className="bg-soc-panel border border-soc-border rounded-xl p-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Hybrid RAG Threat Intelligence (ChromaDB + BM25 + RRF)
            </h3>
            <p className="text-xs text-slate-400">
              {stats
                ? `${stats.indexed_chunks} indexed chunks across ${stats.knowledge_base_files?.length || 0} trusted documents (${stats.embedding_model})`
                : "Loading vector store statistics..."}
            </p>
          </div>
        </div>
        {stats?.knowledge_base_files?.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {stats.knowledge_base_files.map((f) => (
              <span
                key={f}
                className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-slate-300"
              >
                {f}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Search Form */}
      <form
        onSubmit={handleSearch}
        className="bg-soc-panel border border-soc-border rounded-xl p-5 flex flex-col md:flex-row gap-3"
      >
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Ask about MITRE techniques, CVE-2014-0160, NIST SP 800-61, or CISA advisories..."
            className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-sky-400"
          />
        </div>
        <select
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
          className="px-3.5 py-2.5 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 focus:outline-none focus:border-sky-400"
        >
          {SOURCES.map((s) => (
            <option key={s || "all"} value={s}>
              {s || "All Trusted Sources"}
            </option>
          ))}
        </select>
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition-colors"
        >
          {loading ? "Searching..." : "Search KB"}
        </button>
      </form>

      <ErrorBanner message={error} />

      {/* Results */}
      {result && (
        <div className="space-y-5">
          {result.any_injection_flagged && (
            <div className="flex items-center gap-2 bg-rose-500/10 border border-rose-500/40 text-rose-200 px-4 py-2.5 rounded-lg text-xs">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              Prompt-injection text detected in a retrieved chunk and neutralized before synthesis.
            </div>
          )}

          {/* Grounded Answer */}
          <div className="bg-soc-panel border border-soc-border rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-sky-400" />
                RAG-Grounded Response
              </h3>
              <div className="flex items-center gap-2">
                <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                  provider: {result.llm_provider}
                </span>
                <span
                  className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] border ${
                    result.citation_check?.all_citations_valid
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                      : "bg-amber-500/15 text-amber-300 border-amber-500/40"
                  }`}
                >
                  <CheckCircle2 className="w-3 h-3" />
                  {result.citation_check?.all_citations_valid
                    ? "All Citations Validated"
                    : "Unverified Tag Stripped"}
                </span>
              </div>
            </div>
            <pre className="whitespace-pre-wrap font-sans text-sm text-slate-200 leading-relaxed bg-slate-900/70 border border-slate-800 rounded-lg p-4">
              {result.answer}
            </pre>
          </div>

          {/* Citation Cards */}
          <div>
            <h4 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-3">
              Verified Source Citations ({result.citations?.length || 0})
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(result.citations || []).map((cit) => (
                <div
                  key={cit.citation_tag}
                  className="bg-soc-panel border border-soc-border rounded-xl p-4 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 font-mono text-xs font-semibold border border-sky-500/30">
                        [{cit.citation_tag}]
                      </span>
                      <span className="text-xs font-semibold text-white">{cit.source_name}</span>
                      {cit.mitre_technique_id && (
                        <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 font-mono text-[10px] border border-purple-500/30">
                          {cit.mitre_technique_id}
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">
                      rerank {cit.rerank_score?.toFixed(2)}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-slate-200">{cit.document_title}</p>
                  <p className="text-xs text-slate-400 leading-relaxed">{cit.excerpt}</p>
                  {cit.source_url && (
                    <a
                      href={cit.source_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] text-sky-400 hover:underline pt-1"
                    >
                      Official Reference <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
