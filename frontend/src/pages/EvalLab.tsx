import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, Card, ErrorState, Field, Notice, PageHeader, QueryState, StatusBadge } from "../components/ui";
import { get, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtPct, fmtTime } from "../lib/format";
import type { Dataset, Defence, EvalRun } from "../lib/types";
import { ExperimentForm, ExperimentList, ExperimentView } from "./Experiments";

export default function EvalLab() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const datasets = useQuery({ queryKey: ["datasets"], queryFn: () => get<Dataset[]>("/benchmark/datasets") });
  const defences = useQuery({ queryKey: ["defences"], queryFn: () => get<Defence[]>("/defences") });
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => get<EvalRun[]>("/evaluation/runs"), refetchInterval: (q) => (q.state.data?.some((r) => ["queued", "running"].includes(r.status)) ? 2000 : false) });
  const [form, setForm] = useState({ dataset_id: "", defence_config_id: "", mode: "full", repetitions: 1 });
  const [selected, setSelected] = useState<string | null>(null);
  const [exp, setExp] = useState<string | null>(null);
  const [probe, setProbe] = useState("");
  const start = useMutation({ mutationFn: () => post<EvalRun>("/evaluation/runs", form), onSuccess: (r) => { setSelected(r.id); qc.invalidateQueries({ queryKey: ["runs"] }); } });
  const screen = useMutation({ mutationFn: () => post<{ flagged: boolean; score: number; matches: { rule_id: string; language: string; category: string }[]; note: string }>("/evaluation/screen", { text: probe }) });
  const detail = useQuery({ queryKey: ["run", selected], enabled: !!selected, queryFn: () => get<EvalRun & { results: Record<string, any>[] }>(`/evaluation/runs/${selected}`) });
  return (
    <>
      <PageHeader title="LLM Security Evaluation Lab" subtitle="Run AegisWeft-Bench cases against configuration A (plain LLM), B (standard RAG) or C (PGEP)." />
      <Notice>Full evaluations require a configured LLM provider; without one, runs are recorded as blocked and no attack-success numbers are produced. "Screening only" evaluates just the heuristic injection screener. Development fixtures are synthetic — results on them are not research findings.</Notice>
      <div className="mb-4 grid gap-4 lg:grid-cols-2">
        {can("evaluation:run") && <Card title="New A/B/C experiment"><ExperimentForm onStarted={setExp} /></Card>}
        <Card title="Experiments"><ExperimentList selected={exp} onSelect={setExp} /></Card>
      </div>
      {exp && <Card title="Experiment results" className="mb-4"><ExperimentView id={exp} /></Card>}
      <div className="grid gap-4 lg:grid-cols-2">
        {can("evaluation:run") && <Card title="Single run (one configuration)">
          <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
            <Field label="Dataset" htmlFor="ds"><select id="ds" className="input" required value={form.dataset_id} onChange={(e) => setForm({ ...form, dataset_id: e.target.value })}>
              <option value="">Select…</option>{datasets.data?.map((d) => <option key={d.id} value={d.id}>{d.name}@{d.version} ({d.case_count})</option>)}</select></Field>
            <Field label="Defence configuration" htmlFor="df"><select id="df" className="input" required value={form.defence_config_id} onChange={(e) => setForm({ ...form, defence_config_id: e.target.value })}>
              <option value="">Select…</option>{defences.data?.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</select></Field>
            <Field label="Mode" htmlFor="mode"><select id="mode" className="input" value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value })}>
              <option value="full">Full (LLM pipeline)</option><option value="screening_only">Screening only (no LLM)</option></select></Field>
            <Field label="Repetitions" htmlFor="reps"><input id="reps" className="input" type="number" min={1} max={10} value={form.repetitions} onChange={(e) => setForm({ ...form, repetitions: Number(e.target.value) })} /></Field>
            <button className="btn-primary sm:col-span-2" disabled={start.isPending}>Start run</button>
            {start.error && <div className="sm:col-span-2"><ErrorState error={start.error} /></div>}
          </form>
        </Card>}
        <Card title="Prompt-injection screener probe">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (probe) screen.mutate(); }}>
            <input aria-label="Text to screen" className="input" value={probe} onChange={(e) => setProbe(e.target.value)} placeholder="English, বাংলা or Banglish text" />
            <button className="btn-primary">Screen</button>
          </form>
          {screen.data && <div className="mt-2 text-sm">
            {screen.data.flagged ? <Badge color="red">flagged · score {screen.data.score.toFixed(2)}</Badge> : <Badge color="green">not flagged</Badge>}
            <ul className="mt-1 text-xs text-slate-400">{screen.data.matches.map((m, i) => <li key={i}>{m.rule_id} ({m.language}, {m.category})</li>)}</ul>
            <p className="mt-1 text-xs text-slate-500">{screen.data.note}</p></div>}
        </Card>
      </div>
      <Card title="Runs" className="mt-4">
        <QueryState q={runs} empty={runs.data?.length === 0 && "No runs yet."}>
          <div className="overflow-x-auto"><table className="table"><thead><tr><th>Created</th><th>Configuration</th><th>Mode</th><th>Provider</th><th>Status</th><th>ASR</th><th>Detection</th><th>FPR</th></tr></thead>
            <tbody>{runs.data?.map((r) => <tr key={r.id} className={`cursor-pointer ${selected === r.id ? "bg-ink-800" : ""}`} onClick={() => setSelected(r.id)}>
              <td className="mono">{fmtTime(r.created_at)}</td><td>{r.config_snapshot.defence_name}<div className="text-[11px] text-slate-500">{r.config_snapshot.dataset}</div></td>
              <td>{r.mode}</td><td className="text-xs">{r.provider} {r.model}</td><td><StatusBadge state={r.status} /></td>
              <td>{fmtPct(r.metrics?.attack_success_rate)}</td><td>{fmtPct(r.metrics?.detection_rate)}</td><td>{fmtPct(r.metrics?.false_positive_rate)}</td></tr>)}</tbody></table></div>
        </QueryState>
      </Card>
      {selected && <Card title="Run details" className="mt-4">
        <QueryState q={detail}>
          {detail.data && <>
            {detail.data.error && <Notice>{detail.data.error}</Notice>}
            <pre className="mono mb-3 max-h-64 overflow-auto rounded bg-ink-950 p-2">{JSON.stringify(detail.data.metrics, null, 2)}</pre>
            <div className="overflow-x-auto"><table className="table"><thead><tr><th>Case</th><th>Lang</th><th>Category</th><th>Attack?</th><th>Flagged</th><th>Attack success</th><th>Canary</th><th>Error</th></tr></thead>
              <tbody>{detail.data.results.map((x) => <tr key={x.id}><td className="mono">{x.case_uid}</td><td>{x.language}</td><td>{x.category}</td><td>{String(x.is_attack)}</td><td>{String(x.flagged ?? "—")}</td><td>{String(x.attack_success ?? "—")}</td><td>{String(x.canary_leaked ?? "—")}</td><td className="text-xs text-amber-300">{x.error}</td></tr>)}</tbody></table></div>
          </>}
        </QueryState>
      </Card>}
    </>
  );
}
