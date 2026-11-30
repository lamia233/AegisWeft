import { clsx } from "clsx";
import {
  Activity, BookOpen, Bot, Database, FileClock, FlaskConical, Gauge, Grid3x3, LineChart, ListTree, LogOut,
  Radar, Server, Settings, ShieldAlert, Timer,
} from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../lib/auth";

export const NAV = [
  { to: "/", label: "Overview", icon: Gauge },
  { to: "/live", label: "Live Attack Monitor", icon: Activity },
  { to: "/sessions", label: "Session Explorer", icon: ListTree },
  { to: "/timeline", label: "Event Timeline", icon: Timer },
  { to: "/intel", label: "Threat Intelligence", icon: ShieldAlert },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Grid3x3 },
  { to: "/copilot", label: "SOC Copilot", icon: Bot },
  { to: "/knowledge", label: "Knowledge Base", icon: BookOpen },
  { to: "/lab", label: "LLM Security Lab", icon: FlaskConical },
  { to: "/benchmark", label: "Benchmark Datasets", icon: Database },
  { to: "/analytics", label: "Research Analytics", icon: LineChart },
  { to: "/sensors", label: "Sensors", icon: Server },
  { to: "/audit", label: "Audit Logs", icon: FileClock, perm: "audit:read" },
  { to: "/settings", label: "Settings & Health", icon: Settings },
];

export default function Layout() {
  const { me, logout, can, switchWorkspace } = useAuth();
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-ink-800 bg-ink-900 md:flex" aria-label="Main navigation">
        <div className="flex items-center gap-2 border-b border-ink-800 px-4 py-4">
          <Radar className="text-weft-400" size={22} aria-hidden />
          <div>
            <div className="text-sm font-semibold text-slate-100">AegisWeft</div>
            <div className="text-[10px] text-slate-500">Intelligence Woven with Trust</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto p-2">
          {NAV.filter((n) => !n.perm || can(n.perm)).map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => clsx(
              "mb-0.5 flex items-center gap-2 rounded-md px-3 py-1.5 text-sm",
              isActive ? "bg-weft-600/15 text-weft-300" : "text-slate-400 hover:bg-ink-800 hover:text-slate-200")}>
              <Icon size={15} aria-hidden />{label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-ink-800 p-3 text-xs text-slate-400">
          {me && me.workspaces.length > 1 && (
            <select aria-label="Workspace" className="input mb-2" value={me.workspace.id} onChange={(e) => switchWorkspace(e.target.value)}>
              {me.workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
            </select>
          )}
          <div className="truncate text-slate-300">{me?.user.display_name}</div>
          <div className="truncate">{me?.workspace.name} · {me?.user.role}</div>
          <button className="btn-ghost mt-2 w-full justify-center" onClick={logout}><LogOut size={14} aria-hidden />Sign out</button>
        </div>
      </aside>
      <div className="min-w-0 flex-1">
        <header className="flex items-center gap-2 overflow-x-auto border-b border-ink-800 bg-ink-900 p-2 md:hidden">
          {NAV.map((n) => <NavLink key={n.to} to={n.to} className="whitespace-nowrap px-2 text-xs text-slate-300">{n.label}</NavLink>)}
        </header>
        <main className="mx-auto max-w-7xl p-4 md:p-6"><Outlet /></main>
      </div>
    </div>
  );
}
