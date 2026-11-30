import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Badge, Card, ErrorState, Notice, PageHeader, QueryState, RiskBadge, SyntheticBadge } from "../components/ui";
import { get, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtTime } from "../lib/format";
import type { AnalysisRun, AttackSession, Conversation, EventRow, MitreMatch, Page } from "../lib/types";
import EventDrawer from "./EventDrawer";

interface Detail {
  session: AttackSession; analysis: AnalysisRun | null; mitre_matches: MitreMatch[];
  artifacts: { id: string; type: string; url: string | null; sha256: string | null; filename: string | null }[];
  ml_predictions: { event_id: string; label: string; score: number | null; method: string }[];
}

export default function SessionDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [openEvent, setOpenEvent] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["session", id], queryFn: () => get<Detail>(`/sessions/${id}`) });
  const ev = useQuery({ queryKey: ["session-events", id], queryFn: () => get<Page<EventRow>>("/events", { session_id: id, order: "asc", page_size: 200 }) });
  const analyze = useMutation({ mutationFn: () => post(`/sessions/${id}/analyze`), onSuccess: () => qc.invalidateQueries({ queryKey: ["session", id] }) });
  const index = useMutation({ mutationFn: () => post(`/sessions/${id}/index-evidence`) });
  const ask = useMutation({
    mutationFn: () => post<Conversation>("/copilot/conversations", { title: `Investigate ${q.data?.session.session_ref}`, session_id: id }),
    onSuccess: (c) => nav(`/copilot?c=${c.id}`),
  });
  const d = q.data;
  const a = d?.analysis?.result;
  return (
    <QueryState q={q}>
      {d && <>
        <PageHeader title={`Session ${d.session.session_ref}`} subtitle={`${d.session.src_ip ?? "unknown"} · started ${fmtTime(d.session.started_at)}`}
          actions={<>
            {can("analysis:run") && <button className="btn-ghost" onClick={() => analyze.mutate()} disabled={analyze.isPending}>Re-run analysis</button>}
            {can("knowledge:write") && <button className="btn-ghost" onClick={() => index.mutate()} disabled={index.isPending}>{index.isSuccess ? "Evidence indexed" : "Index as untrusted evidence"}</button>}
            {can("copilot:use") && <button className="btn-primary" onClick={() => ask.mutate()}>Investigate with Copilot</button>}
          </>} />
        {[analyze.error, index.error, ask.error].filter(Boolean).map((e, i) => <ErrorState key={i} error={e} />)}
        {d.session.is_synthetic && <Notice color="violet"><SyntheticBadge /> This session is synthetic demo data generated from fixtures. It is not a real attack.</Notice>}
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Heuristic risk">
            {a ? <>
              <div className="mb-2"><RiskBadge level={a.risk.level} score={a.risk.score} /> <span className="text-xs text-slate-500">{a.risk.method}</span></div>
              <ul className="space-y-1 text-xs text-slate-300">{a.risk.factors.map((f) => <li key={f.factor}>+{f.points} · {f.detail}</li>)}</ul>
              <p className="mt-2 text-xs text-slate-500">{a.risk.disclaimer}</p>
            </> : <p className="text-sm text-slate-400">Not analysed yet.</p>}
          </Card>
          <Card title="Observed (facts from logs)">
            <dl className="grid grid-cols-2 gap-1 text-xs">
              {a && Object.entries(a.observed).filter(([, v]) => typeof v !== "object").map(([k, v]) => <Fragment key={k}><dt className="text-slate-400">{k}</dt><dd className="text-slate-200">{String(v)}</dd></Fragment>)}
              <dt className="text-slate-400">client</dt><dd className="mono">{d.session.client_version ?? "—"}</dd>
            </dl>
          </Card>
          <Card title="Inferred (hypotheses)">
            {a ? <>
              <div className="flex flex-wrap gap-1">{a.inferred.profile?.labels.map((l) => <Badge key={l} color="amber">{l}</Badge>)}</div>
              <div className="mt-2 flex flex-wrap gap-1">{Object.entries(a.inferred.behaviour_categories ?? {}).map(([c, n]) => <Badge key={c}>{c} × {n}</Badge>)}</div>
              <p className="mt-2 text-xs text-slate-500">{a.inferred.caveat}</p>
            </> : <p className="text-sm text-slate-400">—</p>}
          </Card>
        </div>
        <Card title="Candidate MITRE ATT&CK mappings" className="mt-4">
          <p className="mb-2 text-xs text-slate-500">Rule-based candidates linked to specific events. Not confirmed attribution.</p>
          {d.mitre_matches.length === 0 ? <p className="text-sm text-slate-400">No candidate techniques.</p> :
            <table className="table"><thead><tr><th>Technique</th><th>Tactic</th><th>Rule</th><th>Status</th></tr></thead>
              <tbody>{d.mitre_matches.map((m) => <tr key={m.id}><td><span className="mono">{m.technique_id}</span> {m.technique_name}</td><td>{m.tactic}</td><td className="mono">{m.rule_id}</td><td><Badge color="amber">{m.status}</Badge></td></tr>)}</tbody></table>}
        </Card>
        {d.artifacts.length > 0 && <Card title="Artifacts (never executed or fetched)" className="mt-4">
          <table className="table"><thead><tr><th>Type</th><th>URL</th><th>SHA-256</th></tr></thead>
            <tbody>{d.artifacts.map((x) => <tr key={x.id}><td>{x.type}</td><td className="mono break-all">{x.url}</td><td className="mono break-all">{x.sha256}</td></tr>)}</tbody></table>
        </Card>}
        <Card title="Event timeline" className="mt-4" actions={<Link className="text-xs text-weft-400" to={`/timeline?session_id=${id}`}>Open in timeline</Link>}>
          <QueryState q={ev}>
            <ol className="space-y-1">{ev.data?.items.map((e) => {
              const cc = a?.command_classifications.find((c) => c.event_id === e.id);
              return (
                <li key={e.id} className="flex flex-wrap items-start gap-2 border-b border-ink-800 py-1 text-xs">
                  <span className="mono w-40 shrink-0 text-slate-500">{fmtTime(e.occurred_at)}</span>
                  <Badge>{e.event_type}</Badge>
                  <button className="mono min-w-0 flex-1 break-all text-left text-slate-200 hover:text-weft-300" onClick={() => setOpenEvent(e.id)}>
                    {e.command ?? e.url ?? (e.username != null ? `${e.username} / ${e.password ?? ""}` : e.message ?? "")}
                  </button>
                  {cc?.categories.map((c) => <Badge key={c} color="amber">{c}</Badge>)}
                </li>);
            })}</ol>
          </QueryState>
        </Card>
        {openEvent && <EventDrawer id={openEvent} onClose={() => setOpenEvent(null)} />}
      </>}
    </QueryState>
  );
}
