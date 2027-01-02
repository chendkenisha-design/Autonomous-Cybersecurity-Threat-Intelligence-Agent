import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { getApiError } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import { ErrorBanner } from "../components/UI.jsx";

export default function LoginPage() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState("login");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("admin@soc.local");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email, password);
      } else {
        await register(fullName, email, password);
      }
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-soc-bg flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-soc-panel border border-soc-border rounded-2xl p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-sky-500/15 border border-sky-400/40 flex items-center justify-center">
            <ShieldCheck className="w-6 h-6 text-sky-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Autonomous SOC</h1>
            <p className="text-xs text-slate-400">
              AI Threat Intelligence & Incident Response
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-1 bg-slate-900 p-1 rounded-lg border border-soc-border mb-6">
          {["login", "register"].map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => {
                setMode(tab);
                setError("");
              }}
              className={`py-2 text-sm font-medium rounded-md transition-colors ${
                mode === tab
                  ? "bg-sky-500/20 text-sky-300 border border-sky-500/30"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {tab === "login" ? "Sign In" : "Create Account"}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === "register" && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
              <input
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Alex Rivera"
                className="w-full px-3.5 py-2.5 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-sky-400"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
            <input
              required
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@soc.local"
              className="w-full px-3.5 py-2.5 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-sky-400"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <input
              required
              type="password"
              minLength={mode === "register" ? 8 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full px-3.5 py-2.5 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-sky-400"
            />
          </div>

          <ErrorBanner message={error} />

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition-colors"
          >
            {submitting
              ? "Authenticating..."
              : mode === "login"
                ? "Access SOC Dashboard"
                : "Register Analyst Account"}
          </button>
        </form>

        <p className="text-[11px] text-slate-500 text-center mt-6">
          Authorized defensive lab environment. All containment actions are simulated.
          Self-registration creates a least-privilege <span className="font-mono text-slate-400">analyst</span> account;{" "}
          <span className="font-mono text-slate-400">lead</span> and{" "}
          <span className="font-mono text-slate-400">admin</span> roles are provisioned by an administrator via{" "}
          <span className="font-mono text-slate-400">scripts/manage_users.py</span>.
        </p>
      </div>
    </div>
  );
}
