import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Badge, Card, PageHeader, Pager, QueryState, SyntheticBadge } from "../components/ui";
import { get } from "../lib/api";
import { fmtTime } from "../lib/format";
import type { EventRow, Page } from "../lib/types";
import EventDrawer from "./EventDrawer";

const TYPES = ["session_connect", "client_version", "login_success", "login_failed", "command_input", "command_failed", "file_download", "file_upload", "session_closed"];

export default function Timeline() {
  const [sp] = useSearchParams();
  const [f, setF] = useState({ event_type: "", src_ip: "", q: "", since: "", until: "", session_id: sp.get("session_id") ?? "" });
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  const params: Record<string, unknown> = { page, page_size: 50, order: "asc" };
  Object.entries(f).forEach(([k, v]) => { if (v) params[k] = k === "since" || k === "until" ? new Date(v).toISOString() : v; });
  const q = useQuery({ queryKey: ["timeline", params], queryFn: () => get<Page<EventRow>>("/events", params) });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => { setF({ ...f, [k]: e.target.value }); setPage(1); };
  return (
    <>
      <PageHeader title="Event Timeline" subtitle="Chronological normalized events (UTC). Click an event for provenance and the raw record." />
      <Card className="mb-4"><div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <select aria-label="Event type" className="input" value={f.event_type} onChange={set("event_type")}><option value="">All types</option>{TYPES.map((t) => <option key={t}>{t}</option>)}</select>
        <input aria-label="Source IP" className="input" placeholder="Source IP" value={f.src_ip} onChange={set("src_ip")} />
        <input aria-label="Search command or URL" className="input" placeholder="Command / URL contains" value={f.q} onChange={set("q")} />
        <input aria-label="Since" className="input" type="datetime-local" value={f.since} onChange={set("since")} />
        <input aria-label="Until" className="input" type="datetime-local" value={f.until} onChange={set("until")} />
        {f.session_id && <button className="btn-ghost" onClick={() => setF({ ...f, session_id: "" })}>Clear session filter</button>}
      </div></Card>
      <Card>
        <QueryState q={q} empty={q.data?.total === 0 && "No events match."}>
          <ol className="relative border-l border-ink-700 pl-4">{q.data?.items.map((e) => (
            <li key={e.id} className="mb-2">
              <span className="absolute -left-1 mt-1.5 h-2 w-2 rounded-full bg-weft-500" aria-hidden />
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="mono text-slate-500">{fmtTime(e.occurred_at)}</span><Badge>{e.event_type}</Badge>
                <span className="mono text-slate-400">{e.src_ip}</span><SyntheticBadge show={e.is_synthetic} />
                <Link className="text-weft-400 hover:underline" to={`/sessions/${e.session_id}`}>session</Link>
              </div>
              <button className="mono mt-0.5 block break-all text-left text-xs text-slate-200 hover:text-weft-300" onClick={() => setOpen(e.id)}>
                {e.command ?? e.url ?? (e.username != null ? `login ${e.username} / ${e.password ?? ""}` : e.message ?? "(details)")}
              </button>
            </li>))}</ol>
          {q.data && <Pager page={page} pageSize={50} total={q.data.total} onPage={setPage} />}
        </QueryState>
      </Card>
      {open && <EventDrawer id={open} onClose={() => setOpen(null)} />}
    </>
  );
}
