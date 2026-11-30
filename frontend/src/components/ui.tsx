import { clsx } from "clsx";
import { AlertTriangle, FlaskConical, Inbox, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { errorMessage } from "../lib/api";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">{title}</h1>
        {subtitle && <p className="mt-1 max-w-3xl text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, children, className, actions }: { title?: string; children: ReactNode; className?: string; actions?: ReactNode }) {
  return (
    <section className={clsx("card", className)}>
      {(title || actions) && (
        <div className="mb-3 flex items-center justify-between gap-2">
          {title && <h2 className="text-sm font-semibold text-slate-200">{title}</h2>}
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="card">
      <div className="text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-slate-100">{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

const tone: Record<string, string> = {
  green: "border-weft-600/60 bg-weft-600/10 text-weft-300",
  amber: "border-amber-700/60 bg-amber-900/20 text-amber-300",
  red: "border-red-800/60 bg-red-950/40 text-red-300",
  slate: "border-ink-600 bg-ink-800 text-slate-300",
  violet: "border-violet-700/60 bg-violet-950/30 text-violet-300",
};

export function Badge({ children, color = "slate", title }: { children: ReactNode; color?: keyof typeof tone; title?: string }) {
  return <span title={title} className={clsx("inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium", tone[color])}>{children}</span>;
}

export function SyntheticBadge({ show = true }: { show?: boolean }) {
  if (!show) return null;
  return <Badge color="violet" title="Synthetic demo data — not a real security event"><FlaskConical size={11} aria-hidden />SYNTHETIC</Badge>;
}

export function StatusBadge({ state }: { state: string }) {
  const c = ({ Healthy: "green", Connected: "green", completed: "green", "Not Configured": "slate", Disabled: "slate",
    "Not Tested": "amber", queued: "amber", running: "amber", blocked: "amber", Error: "red", failed: "red" } as const)[state] ?? "slate";
  return <Badge color={c}>{state}</Badge>;
}

export function RiskBadge({ level, score }: { level?: string | null; score?: number | null }) {
  if (!level) return <Badge>unanalysed</Badge>;
  const c = ({ critical: "red", high: "red", medium: "amber", low: "green", informational: "slate" } as const)[level] ?? "slate";
  return <Badge color={c} title="Heuristic triage score (heuristic-v1), not a probability">{level}{score != null && ` · ${score.toFixed(0)}`}</Badge>;
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return <div role="status" className="flex items-center gap-2 p-6 text-sm text-slate-400"><Loader2 className="animate-spin" size={16} aria-hidden />{label}</div>;
}

export function ErrorState({ error }: { error: unknown }) {
  return <div role="alert" className="flex items-start gap-2 rounded-md border border-red-900 bg-red-950/40 p-3 text-sm text-red-200"><AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />{errorMessage(error)}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="flex flex-col items-center gap-2 p-8 text-center text-sm text-slate-400"><Inbox size={20} aria-hidden />{children}</div>;
}

export function Notice({ children, color = "amber" }: { children: ReactNode; color?: "amber" | "slate" | "violet" }) {
  return <div className={clsx("mb-4 rounded-md border p-3 text-sm", tone[color])}>{children}</div>;
}

export function QueryState({ q, empty, children }: { q: { isLoading: boolean; error: unknown }; empty?: boolean | ReactNode; children: ReactNode }) {
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorState error={q.error} />;
  if (empty) return <Empty>{empty === true ? "No data yet." : empty}</Empty>;
  return <>{children}</>;
}

export function Pager({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
      <span>{total} total</span>
      <div className="flex items-center gap-2">
        <button className="btn-ghost" disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
        <span>Page {page} / {pages}</span>
        <button className="btn-ghost" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

export function Field({ label, children, htmlFor }: { label: string; children: ReactNode; htmlFor?: string }) {
  return <div><label className="label" htmlFor={htmlFor}>{label}</label>{children}</div>;
}
