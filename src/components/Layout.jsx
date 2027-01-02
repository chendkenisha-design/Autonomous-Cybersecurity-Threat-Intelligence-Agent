import {
  Activity,
  BookOpen,
  Cpu,
  Gauge,
  LayoutDashboard,
  LogOut,
  SearchCode,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useAuth } from "../context/AuthContext.jsx";

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "detection", label: "Threat Detection", icon: ShieldAlert },
  { id: "investigation", label: "AI Investigation", icon: SearchCode },
  { id: "intel", label: "Threat Intelligence", icon: BookOpen },
  { id: "risk", label: "Risk Assessment", icon: Gauge },
  { id: "response", label: "Incident Response", icon: Activity },
  { id: "mlops", label: "MLOps & LLMOps", icon: Cpu },
];

export default function Layout({ activePage, onNavigate, children }) {
  const { user, logout } = useAuth();
  const currentNav = NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen flex bg-soc-bg text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 bg-soc-panel border-r border-soc-border flex flex-col">
        <div className="px-5 py-5 border-b border-soc-border flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-400/40 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-sky-400" />
          </div>
          <div>
            <h1 className="font-semibold text-sm text-white leading-tight">Autonomous SOC</h1>
            <p className="text-[11px] text-slate-400">Multi-Agent Defense AI</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = item.id === activePage;
            return (
              <button
                key={item.id}
                onClick={() => onNavigate(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all ${
                  active
                    ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-soc-border">
          <div className="bg-slate-900/90 border border-soc-border rounded-lg p-3 mb-3">
            <p className="text-xs font-medium text-white truncate">{user?.full_name}</p>
            <p className="text-[11px] text-slate-400 truncate">{user?.email}</p>
            <span className="inline-block mt-2 px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-sky-500/15 text-sky-300 border border-sky-500/30">
              role: {user?.role}
            </span>
          </div>
          <button
            onClick={logout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-300 bg-slate-800/70 hover:bg-rose-500/20 hover:text-rose-300 border border-slate-700 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-6 border-b border-soc-border bg-soc-panel/60 backdrop-blur flex items-center justify-between">
          <div className="flex items-center gap-3">
            <currentNav.icon className="w-5 h-5 text-sky-400" />
            <h2 className="text-lg font-semibold text-white">{currentNav.label}</h2>
          </div>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              Simulation Mode Active
            </span>
          </div>
        </header>
        <main className="flex-1 p-6 overflow-y-auto">{children}</main>
      </div>
    </div>
  );
}
