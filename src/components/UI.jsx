import { AlertTriangle, Loader2 } from "lucide-react";

const BADGE_STYLES = {
  Critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  Low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  BENIGN: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  pending: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  pending_approval: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  approved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  contained_simulated: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  rejected: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  closed: "bg-slate-600/20 text-slate-300 border-slate-600/40",
  open: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  stable: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  moderate_drift: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  significant_drift: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

export function SeverityBadge({ value }) {
  const style = BADGE_STYLES[value] || "bg-rose-500/15 text-rose-300 border-rose-500/40";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${style}`}>
      {value}
    </span>
  );
}

export function StatCard({ title, value, subtitle, icon: Icon, accent = "text-sky-400" }) {
  return (
    <div className="bg-soc-panel border border-soc-border rounded-xl p-5 flex items-start justify-between hover:border-slate-600 transition-colors">
      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 font-medium">{title}</p>
        <p className="text-3xl font-semibold text-white mt-2 font-mono">{value}</p>
        {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-lg bg-slate-800/80 border border-slate-700 ${accent}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </div>
  );
}

export function ScoreBar({ value, max = 100, colorClass = "bg-sky-400" }) {
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  return (
    <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
      <div className={`h-full rounded-full transition-all ${colorClass}`} style={{ width: `${pct}%` }} />
    </div>
  );
}

export function LoadingState({ label = "Loading SOC telemetry..." }) {
  return (
    <div className="flex items-center justify-center py-16 text-slate-400 gap-3">
      <Loader2 className="w-5 h-5 animate-spin text-sky-400" />
      <span className="text-sm">{label}</span>
    </div>
  );
}

export function ErrorBanner({ message }) {
  if (!message) return null;
  return (
    <div className="flex items-center gap-2.5 bg-rose-500/10 border border-rose-500/40 text-rose-200 px-4 py-3 rounded-lg text-sm">
      <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({ title, description }) {
  return (
    <div className="text-center py-14 px-6 bg-soc-panel/60 border border-dashed border-soc-border rounded-xl">
      <p className="text-slate-200 font-medium">{title}</p>
      {description && <p className="text-slate-400 text-sm mt-1 max-w-md mx-auto">{description}</p>}
    </div>
  );
}
