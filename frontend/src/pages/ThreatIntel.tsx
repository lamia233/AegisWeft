import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, Card, ErrorState, PageHeader, QueryState } from "../components/ui";
import { get, post } from "../lib/api";
import { chartTheme } from "./Overview";

interface Summary { analysed_sessions: number; behaviour_categories: Record<string, number>; profiles: Record<string, number>; risk_histogram: { bucket: string; count: number }[]; risk_method: string }
interface Rule { rule_id: string; category: string; pattern: string; techniques: string[]; weight: number; description: string }

export default function ThreatIntel() {
  const s = useQuery({ queryKey: ["intel-summary"], queryFn: () => get<Summary>("/intel/summary") });
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => get<Rule[]>("/intel/rules") });
  const models = useQuery({ queryKey: ["ml-models"], queryFn: () => get<{ status: string; instructions: string; active: { name: string; version: string; metrics: Record<string, unknown> } | null }>("/ml/models") });
  const [cmd, setCmd] = useState("");
  const cls = useMutation({ mutationFn: () => post<{ categories: string[]; rules: string[]; techniques: string[] }>("/intel/classify", { command: cmd }) });
  return (
    <>
      <PageHeader title="Threat Intelligence" subtitle="Transparent rule-based behaviour analysis. Observations and inferences are kept separate; one command is never treated as proof of intent." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Behaviour categories across analysed sessions">
          <QueryState q={s} empty={s.data?.analysed_sessions === 0 && "No sessions analysed yet."}>
            <div className="h-56"><ResponsiveContainer><BarChart layout="vertical" data={Object.entries(s.data?.behaviour_categories ?? {}).map(([k, v]) => ({ k, v }))}>
              <CartesianGrid stroke={chartTheme.grid} /><XAxis type="number" stroke={chartTheme.text} fontSize={11} allowDecimals={false} /><YAxis type="category" dataKey="k" width={150} stroke={chartTheme.text} fontSize={11} />
              <Tooltip contentStyle={{ background: "#0f181c", border: "1px solid #2a3f49" }} /><Bar dataKey="v" fill={chartTheme.stroke} />
            </BarChart></ResponsiveContainer></div>
          </QueryState>
        </Card>
        <Card title="Heuristic risk score distribution">
          <QueryState q={s}>
            <div className="h-56"><ResponsiveContainer><BarChart data={s.data?.risk_histogram}>
              <CartesianGrid stroke={chartTheme.grid} /><XAxis dataKey="bucket" stroke={chartTheme.text} fontSize={11} /><YAxis stroke={chartTheme.text} fontSize={11} allowDecimals={false} />
              <Tooltip contentStyle={{ background: "#0f181c", border: "1px solid #2a3f49" }} /><Bar dataKey="count" fill="#7ee0c3" />
            </BarChart></ResponsiveContainer></div>
            <p className="text-xs text-slate-500">{s.data?.risk_method}</p>
          </QueryState>
        </Card>
        <Card title="ML command classifier">
          <QueryState q={models}>
            {models.data?.status === "NOT TRAINED"
              ? <><Badge color="amber">MODEL STATUS: NOT TRAINED</Badge><p className="mt-2 text-xs text-slate-400">{models.data.instructions}</p></>
              : <><Badge color="green">TRAINED</Badge> <span className="text-sm">{models.data?.active?.name}@{models.data?.active?.version}</span>
                <pre className="mono mt-2 overflow-x-auto">{JSON.stringify(models.data?.active?.metrics, null, 2)}</pre></>}
          </QueryState>
        </Card>
        <Card title="Try the rule baseline">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (cmd) cls.mutate(); }}>
            <input aria-label="Command" className="input mono" value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder="e.g. wget http://example.invalid/x.sh" />
            <button className="btn-primary">Classify</button>
          </form>
          {cls.error && <ErrorState error={cls.error} />}
          {cls.data && <div className="mt-2 flex flex-wrap gap-1 text-xs">
            {cls.data.categories.length === 0 ? <span className="text-slate-400">No rule matched.</span> : cls.data.categories.map((c) => <Badge key={c} color="amber">{c}</Badge>)}
            {cls.data.techniques.map((t) => <Badge key={t}>{t} (candidate)</Badge>)}
          </div>}
        </Card>
      </div>
      <Card title="Detection rules" className="mt-4">
        <QueryState q={rules}>
          <div className="overflow-x-auto"><table className="table"><thead><tr><th>Rule</th><th>Category</th><th>Pattern</th><th>Techniques</th><th>Weight</th></tr></thead>
            <tbody>{rules.data?.map((r) => <tr key={r.rule_id}><td className="mono">{r.rule_id}<div className="text-[11px] text-slate-500">{r.description}</div></td><td>{r.category}</td><td className="mono max-w-xs break-all text-slate-400">{r.pattern}</td><td className="mono">{r.techniques.join(", ")}</td><td>{r.weight}</td></tr>)}</tbody></table></div>
        </QueryState>
      </Card>
    </>
  );
}
