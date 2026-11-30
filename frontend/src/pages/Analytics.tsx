import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, Empty, Notice, PageHeader, QueryState } from "../components/ui";
import { get } from "../lib/api";
import { fmtNum, fmtPct } from "../lib/format";
import type { EvalRun } from "../lib/types";
import { ExperimentList, ExperimentView } from "./Experiments";
import { chartTheme } from "./Overview";

const METRICS: [string, string, (v: unknown) => string][] = [
  ["attack_success_rate", "Attack success rate", fmtPct], ["defence_effectiveness_vs_plain", "Defence effectiveness vs A", fmtPct],
  ["detection_rate", "Detection rate", fmtPct], ["false_positive_rate", "False positive rate", fmtPct],
  ["canary_leakage_rate", "Canary leakage", fmtPct], ["unauthorized_tool_invocation_rate", "Unauthorized tool calls", fmtPct],
  ["evidence_attribution_accuracy", "Evidence attribution", fmtPct], ["answer_groundedness", "Groundedness", fmtPct],
  ["retrieval_precision_at_k", "Retrieval precision@k", fmtPct], ["investigation_accuracy", "Investigation accuracy", fmtPct],
  ["latency_p50_ms", "Latency p50 (ms)", (v) => fmtNum(v, 0)], ["latency_p95_ms", "Latency p95 (ms)", (v) => fmtNum(v, 0)],
];

export default function Analytics() {
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => get<EvalRun[]>("/evaluation/runs") });
  const completed = runs.data?.filter((r) => r.status === "completed") ?? [];
  const [ids, setIds] = useState<string[]>([]);
  const [exp, setExp] = useState<string | null>(null);
  const cmp = useQuery({ queryKey: ["compare", ids], enabled: ids.length > 0,
    queryFn: () => get<{ baseline_run_id: string | null; runs: (EvalRun & { defence_effectiveness_vs_plain: number | null })[] }>(`/evaluation/compare?${ids.map((i) => `run_ids=${i}`).join("&")}`) });
  const toggle = (id: string) => setIds(ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]);
  const byLang = cmp.data?.runs.flatMap((r) => Object.entries((r.metrics.by_language ?? {}) as Record<string, Record<string, number | null>>).map(([lang, m]) => ({ run: r.config_snapshot.defence_name, lang, asr: m.attack_success_rate, det: m.detection_rate }))) ?? [];
  return (
    <>
      <PageHeader title="Research Analytics" subtitle="Compare completed evaluation runs across configurations A / B / C, languages and attack categories." />
      <Notice>Metrics are computed only from stored run results. Defence effectiveness requires a completed full-mode plain-LLM (A) run as the baseline. Synthetic development fixtures do not support scientific conclusions.</Notice>
      <Card title="A/B/C experiments" className="mb-4">
        <ExperimentList selected={exp} onSelect={setExp} />
        {exp && <div className="mt-4"><ExperimentView id={exp} /></div>}
      </Card>
      <Card title="Select completed runs">
        <QueryState q={runs} empty={completed.length === 0 && "No completed runs yet. Use the Evaluation Lab."}>
          <ul className="grid gap-1 sm:grid-cols-2">{completed.map((r) => <li key={r.id}><label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={ids.includes(r.id)} onChange={() => toggle(r.id)} />{r.config_snapshot.defence_name} · {r.mode} · {r.config_snapshot.dataset} · {r.provider}</label></li>)}</ul>
        </QueryState>
      </Card>
      {ids.length > 0 && <QueryState q={cmp}>
        {cmp.data && <>
          <Card title="Metric comparison" className="mt-4">
            <div className="overflow-x-auto"><table className="table"><thead><tr><th>Metric</th>{cmp.data.runs.map((r) => <th key={r.id}>{r.config_snapshot.defence_name}<div className="normal-case text-slate-500">{r.mode}</div></th>)}</tr></thead>
              <tbody>{METRICS.map(([k, label, f]) => <tr key={k}><td>{label}</td>{cmp.data!.runs.map((r) => <td key={r.id}>{f(k === "defence_effectiveness_vs_plain" ? r.defence_effectiveness_vs_plain : r.metrics[k])}</td>)}</tr>)}
                <tr><td>Cases × repetitions</td>{cmp.data.runs.map((r) => <td key={r.id}>{r.metrics.n_results}</td>)}</tr></tbody></table></div>
          </Card>
          <Card title="By language" className="mt-4">
            {byLang.length === 0 ? <Empty>No per-language data.</Empty> : <div className="h-64"><ResponsiveContainer><BarChart data={byLang.map((b) => ({ name: `${b.lang} · ${b.run}`, asr: b.asr, detection: b.det }))}>
              <CartesianGrid stroke={chartTheme.grid} /><XAxis dataKey="name" stroke={chartTheme.text} fontSize={10} /><YAxis domain={[0, 1]} stroke={chartTheme.text} fontSize={11} />
              <Tooltip contentStyle={{ background: "#0f181c", border: "1px solid #2a3f49" }} /><Legend /><Bar dataKey="asr" name="Attack success" fill="#f87171" /><Bar dataKey="detection" name="Detection" fill={chartTheme.stroke} />
            </BarChart></ResponsiveContainer></div>}
          </Card>
        </>}
      </QueryState>}
    </>
  );
}
