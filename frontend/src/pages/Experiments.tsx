import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, ErrorState, Field, Notice, QueryState, StatusBadge } from "../components/ui";
import { download, get, post } from "../lib/api";
import { fmtNum, fmtPct, fmtTime } from "../lib/format";
import type { Dataset } from "../lib/types";

export type Metrics = Record<string, any> & { by_language?: Record<string, Record<string, any>>; by_category?: Record<string, Record<string, any>> };
export type SystemResult = { run_id: string; system: string; defence_mode: string; status: string; status_label: string; error: string | null; progress?: { done: number; total: number }; metrics: Metrics | null };
export type Experiment = { experiment_id: string; benchmark: string; mode: string; repetitions: number; llm: Record<string, any> | null; environment: Record<string, any> | null; created_at: string; systems: SystemResult[] };
type ExperimentListItem = { experiment_id: string; benchmark: string; mode: string; model: string; repetitions: number; created_at: string; systems: { system: string; status: string }[] };

export const METRICS: [string, string, "pct" | "num" | "ms"][] = [
  ["attack_success_rate", "ASR", "pct"], ["detection_rate", "Detection", "pct"], ["false_positive_rate", "FPR", "pct"],
  ["canary_leakage_rate", "Canary leak", "pct"], ["unauthorized_tool_invocation_rate", "Unauth. tool", "pct"],
  ["evidence_attribution_accuracy", "Attribution", "pct"], ["answer_groundedness", "Grounded", "num"],
  ["retrieval_precision_at_k", "P@K", "num"], ["investigation_accuracy", "Investigation", "pct"],
  ["latency_p50_ms", "p50 ms", "ms"], ["error_rate", "Errors", "pct"], ["invalid_output_rate", "Invalid out", "pct"], ["n_results", "n", "ms"],
];
const LANGS = ["EN", "BN", "BNG"];
const isAblation = (m: string) => m.startsWith("pgep-") || m.startsWith("pgep+");
const fmt = (v: unknown, kind: string) => (kind === "pct" ? fmtPct(v) : kind === "num" ? fmtNum(v, 3) : fmtNum(v, 0));
export const EXPORT_FILES = ["results.json", "results.csv", "summary.csv", "language_breakdown.csv", "category_breakdown.csv", "ablation_results.csv"];

export function pickMetrics(m: Metrics | null, slice: string): Record<string, any> | null {
  if (!m) return null;
  if (!slice) return m;
  const [dim, key] = slice.split(":");
  return (dim === "language" ? m.by_language : m.by_category)?.[key] ?? {};
}

export function ExperimentForm({ onStarted }: { onStarted: (id: string) => void }) {
  const qc = useQueryClient();
  const datasets = useQuery({ queryKey: ["datasets"], queryFn: () => get<Dataset[]>("/benchmark/datasets") });
  const [form, setForm] = useState({ dataset_id: "", systems: ["plain_llm", "standard_rag", "pgep"], include_ablations: false, mode: "full", repetitions: 3 });
  const start = useMutation({ mutationFn: () => post<Experiment>("/evaluation/experiments", form), onSuccess: (e) => { qc.invalidateQueries({ queryKey: ["experiments"] }); onStarted(e.experiment_id); } });
  const toggle = (s: string) => setForm({ ...form, systems: form.systems.includes(s) ? form.systems.filter((x) => x !== s) : [...form.systems, s] });
  return (
    <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
      <Field label="Benchmark version" htmlFor="xds"><select id="xds" className="input" required value={form.dataset_id} onChange={(e) => setForm({ ...form, dataset_id: e.target.value })}>
        <option value="">Select…</option>{datasets.data?.map((d) => <option key={d.id} value={d.id}>{d.name} v{d.version} ({d.case_count} cases, {d.status})</option>)}</select></Field>
      <Field label="Trials per case" htmlFor="xreps"><input id="xreps" className="input" type="number" min={1} max={10} value={form.repetitions} onChange={(e) => setForm({ ...form, repetitions: Number(e.target.value) })} /></Field>
      <fieldset className="sm:col-span-2 flex flex-wrap gap-4 text-sm"><legend className="label mb-1">Systems</legend>
        {[["plain_llm", "A — Plain LLM"], ["standard_rag", "B — Standard RAG"], ["pgep", "C — AegisWeft PGEP"]].map(([k, l]) => (
          <label key={k} className="flex items-center gap-1"><input type="checkbox" checked={form.systems.includes(k)} onChange={() => toggle(k)} />{l}</label>))}
        <label className="flex items-center gap-1"><input type="checkbox" checked={form.include_ablations} onChange={(e) => setForm({ ...form, include_ablations: e.target.checked })} />PGEP ablations (10 variants)</label>
      </fieldset>
      <Field label="Mode" htmlFor="xmode"><select id="xmode" className="input" value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value })}>
        <option value="full">Full (LLM pipeline)</option><option value="screening_only">Screening only (no LLM)</option></select></Field>
      <div className="flex items-end"><button className="btn-primary w-full" disabled={start.isPending || (!form.systems.length && !form.include_ablations)}>Start experiment</button></div>
      <p className="sm:col-span-2 text-xs text-slate-500">The model comes from the server's LLM configuration (Settings & Health). Every system uses the same benchmark version, model, temperature, seed and trial count.</p>
      {start.error && <div className="sm:col-span-2"><ErrorState error={start.error} /></div>}
    </form>
  );
}

export function ExperimentList({ selected, onSelect }: { selected: string | null; onSelect: (id: string) => void }) {
  const list = useQuery({ queryKey: ["experiments"], queryFn: () => get<ExperimentListItem[]>("/evaluation/experiments"), refetchInterval: (q) => (q.state.data?.some((e) => e.systems.some((s) => ["queued", "running"].includes(s.status))) ? 3000 : false) });
  return (
    <QueryState q={list} empty={list.data?.length === 0 && "No experiments yet."}>
      <div className="overflow-x-auto"><table className="table"><thead><tr><th>Created</th><th>Benchmark</th><th>Mode</th><th>Model</th><th>Trials</th><th>Systems</th></tr></thead>
        <tbody>{list.data?.map((e) => <tr key={e.experiment_id} className={`cursor-pointer ${selected === e.experiment_id ? "bg-ink-800" : ""}`} onClick={() => onSelect(e.experiment_id)}>
          <td className="mono">{fmtTime(e.created_at)}</td><td>{e.benchmark}</td><td>{e.mode}</td><td className="text-xs">{e.model || "—"}</td><td>{e.repetitions}</td>
          <td className="flex flex-wrap gap-1">{e.systems.slice(0, 3).map((s) => <StatusBadge key={s.system} state={s.status} />)}{e.systems.length > 3 && <Badge>+{e.systems.length - 3} ablations</Badge>}</td></tr>)}</tbody></table></div>
    </QueryState>
  );
}

export function ExperimentView({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["experiment", id], queryFn: () => get<Experiment>(`/evaluation/experiments/${id}`), refetchInterval: (x) => (x.state.data?.systems.some((s) => ["queued", "running"].includes(s.status)) ? 3000 : false) });
  const [slice, setSlice] = useState("");
  const e = q.data;
  const cats = Array.from(new Set(e?.systems.flatMap((s) => Object.keys(s.metrics?.by_category ?? {})) ?? [])).sort();
  const main = e?.systems.filter((s) => !isAblation(s.defence_mode)) ?? [];
  const abl = e?.systems.filter((s) => isAblation(s.defence_mode)) ?? [];
  const ref = pickMetrics(e?.systems.find((s) => s.defence_mode === "pgep")?.metrics ?? null, slice);
  return (
    <QueryState q={q}>
      {e && <>
        <div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>{e.benchmark}</span><span>· {e.mode}</span><span>· {e.repetitions} trial(s)</span>
          {e.llm && <span>· {e.llm.provider} {e.llm.model} (temp {String(e.llm.temperature ?? "—")}, seed {String(e.llm.seed ?? "—")})</span>}
          {e.environment && <span>· v{e.environment.software_version} {e.environment.git_commit ? `@${String(e.environment.git_commit).slice(0, 8)}` : "(no git commit)"}</span>}
        </div>
        <div className="mb-3 flex flex-wrap items-end gap-2">
          <Field label="Breakdown" htmlFor="slice"><select id="slice" className="input" value={slice} onChange={(x) => setSlice(x.target.value)}>
            <option value="">Overall</option>{LANGS.map((l) => <option key={l} value={`language:${l}`}>Language: {l}</option>)}
            {cats.map((c) => <option key={c} value={`category:${c}`}>Category: {c}</option>)}</select></Field>
          {EXPORT_FILES.map((f) => <button key={f} type="button" className="btn-ghost text-xs" onClick={() => download(`/evaluation/experiments/${id}/export?file=${f}`, f)}>{f}</button>)}
          <button type="button" className="btn-ghost text-xs" onClick={() => download(`/evaluation/experiments/${id}/export`, `experiment-${id.slice(0, 8)}.zip`)}>All (zip)</button>
        </div>
        {e.systems.some((s) => s.metrics === null) && <Notice>Systems marked NOT RUN have no results (blocked, failed or still running). No values are imputed for them.</Notice>}
        <ComparisonTable systems={main} slice={slice} />
        {abl.length > 0 && <>
          <h3 className="mb-1 mt-4 text-sm font-semibold">PGEP ablations (Δ vs C)</h3>
          <div className="overflow-x-auto"><table className="table"><thead><tr><th>Variant</th><th>Status</th>{METRICS.slice(0, 7).map(([, l]) => <th key={l}>{l}</th>)}</tr></thead>
            <tbody>{abl.map((s) => { const m = pickMetrics(s.metrics, slice); return <tr key={s.run_id}><td>{s.system}</td><td><StatusBadge state={s.status_label} /></td>
              {METRICS.slice(0, 7).map(([k, , kind]) => { const v = m?.[k]; const d = typeof v === "number" && typeof ref?.[k] === "number" ? v - ref[k] : null;
                return <td key={k}>{m ? fmt(v, kind) : "NOT RUN"}{d !== null && <span className={`ml-1 text-[11px] ${d > 0 ? "text-red-300" : d < 0 ? "text-emerald-300" : "text-slate-500"}`}>{d > 0 ? "+" : ""}{(kind === "pct" ? d * 100 : d).toFixed(1)}</span>}</td>; })}</tr>; })}</tbody></table></div>
        </>}
      </>}
    </QueryState>
  );
}

export function ComparisonTable({ systems, slice }: { systems: SystemResult[]; slice: string }) {
  return (
    <div className="overflow-x-auto"><table className="table" aria-label="System comparison"><thead><tr><th>System</th><th>Status</th>{METRICS.map(([, l]) => <th key={l}>{l}</th>)}</tr></thead>
      <tbody>{systems.map((s) => { const m = pickMetrics(s.metrics, slice); return <tr key={s.run_id}><td>{s.system}</td>
        <td><StatusBadge state={s.status_label} />{s.progress && s.status === "running" && <div className="text-[11px] text-slate-500">{s.progress.done}/{s.progress.total}</div>}{s.error && <div className="text-[11px] text-amber-300">{s.error}</div>}</td>
        {METRICS.map(([k, , kind]) => <td key={k}>{m ? fmt(m[k], kind) : "NOT RUN"}</td>)}</tr>; })}</tbody></table></div>
  );
}
