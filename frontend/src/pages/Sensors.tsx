import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, Card, ErrorState, Notice, PageHeader, QueryState, SyntheticBadge } from "../components/ui";
import { del, get, patch, post, upload } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtTime } from "../lib/format";
import type { Sensor } from "../lib/types";

export default function Sensors() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [created, setCreated] = useState<Sensor | null>(null);
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const q = useQuery({ queryKey: ["sensors"], queryFn: () => get<Sensor[]>("/sensors") });
  const inv = () => qc.invalidateQueries();
  const create = useMutation({ mutationFn: () => post<Sensor>("/sensors", { name }), onSuccess: (s) => { setCreated(s); setName(""); inv(); } });
  const toggle = useMutation({ mutationFn: (s: Sensor) => patch(`/sensors/${s.id}`, undefined, { enabled: !s.is_enabled }), onSuccess: inv });
  const rm = useMutation({ mutationFn: (id: string) => del(`/sensors/${id}`), onSuccess: inv });
  const imp = useMutation({ mutationFn: (v: { id: string; file: File }) => upload<Record<string, unknown>>(`/sensors/${v.id}/import`, v.file), onSuccess: (r) => { setReport(r); inv(); } });
  return (
    <>
      <PageHeader title="Sensor Management" subtitle="Register Cowrie sensors, issue ingestion keys, and import Cowrie JSON log files." />
      <Notice color="slate">No live Cowrie deployment is managed from here. Run Cowrie in an isolated VM/container (never on this host or exposed from it) and forward its JSON log with scripts/forward_cowrie.py using the sensor key.</Notice>
      {can("sensors:manage") && <Card title="Register sensor" className="mb-4">
        <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <input aria-label="Sensor name" className="input max-w-xs" required pattern="[A-Za-z0-9_.\- ]+" placeholder="e.g. lab-cowrie-01" value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn-primary">Register</button>
        </form>
        {create.error && <ErrorState error={create.error} />}
        {created?.ingest_key && <Notice>Ingestion key for <b>{created.name}</b> (shown once): <code className="mono select-all break-all">{created.ingest_key}</code></Notice>}
      </Card>}
      {imp.error && <ErrorState error={imp.error} />}
      {report && <Notice color="slate">Import result: {Object.entries(report).filter(([k]) => k !== "errors").map(([k, v]) => `${k}=${v}`).join(", ")}</Notice>}
      <Card>
        <QueryState q={q} empty={q.data?.length === 0 && "No sensors registered."}>
          <table className="table"><thead><tr><th>Name</th><th>Status</th><th>Key prefix</th><th>Last event</th><th /></tr></thead>
            <tbody>{q.data?.map((s) => <tr key={s.id}>
              <td>{s.name} <SyntheticBadge show={s.is_synthetic} /><div className="text-[11px] text-slate-500">{s.description}</div></td>
              <td>{s.is_enabled ? <Badge color="green">enabled</Badge> : <Badge>disabled</Badge>}</td>
              <td className="mono">{s.ingest_key_prefix}…</td><td className="mono">{fmtTime(s.last_event_at)}</td>
              <td className="flex flex-wrap gap-1">{can("events:ingest") && <label className="btn-ghost cursor-pointer">Import log<input type="file" accept=".json,.jsonl,.log" className="sr-only" onChange={(e) => e.target.files?.[0] && imp.mutate({ id: s.id, file: e.target.files[0] })} /></label>}
                {can("sensors:manage") && <><button className="btn-ghost" onClick={() => toggle.mutate(s)}>{s.is_enabled ? "Disable" : "Enable"}</button>
                  <button className="btn-danger" onClick={() => confirm(`Delete sensor ${s.name} and all its events?`) && rm.mutate(s.id)}>Delete</button></>}</td>
            </tr>)}</tbody></table>
        </QueryState>
      </Card>
    </>
  );
}
