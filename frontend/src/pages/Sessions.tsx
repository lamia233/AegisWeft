import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, PageHeader, Pager, QueryState, RiskBadge, SyntheticBadge } from "../components/ui";
import { get } from "../lib/api";
import { fmtTime } from "../lib/format";
import type { AttackSession, Page } from "../lib/types";

export default function Sessions() {
  const [f, setF] = useState({ q: "", risk_level: "", login_success: "", synthetic: "", sort: "-started_at" });
  const [page, setPage] = useState(1);
  const params = { page, page_size: 25, sort: f.sort, ...(f.q && { q: f.q }), ...(f.risk_level && { risk_level: f.risk_level }),
    ...(f.login_success && { login_success: f.login_success }), ...(f.synthetic && { synthetic: f.synthetic }) };
  const q = useQuery({ queryKey: ["sessions", params], queryFn: () => get<Page<AttackSession>>("/sessions", params) });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => { setF({ ...f, [k]: e.target.value }); setPage(1); };
  return (
    <>
      <PageHeader title="Session Explorer" subtitle="Search and filter SSH honeypot sessions." />
      <Card className="mb-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <input aria-label="Search" className="input" placeholder="Session ref, IP or username" value={f.q} onChange={set("q")} />
          <select aria-label="Risk level" className="input" value={f.risk_level} onChange={set("risk_level")}>
            <option value="">Any risk</option>{["informational", "low", "medium", "high", "critical"].map((l) => <option key={l}>{l}</option>)}
          </select>
          <select aria-label="Login" className="input" value={f.login_success} onChange={set("login_success")}>
            <option value="">Any login result</option><option value="true">Login succeeded</option><option value="false">No successful login</option>
          </select>
          <select aria-label="Data origin" className="input" value={f.synthetic} onChange={set("synthetic")}>
            <option value="">Real + synthetic</option><option value="false">Real only</option><option value="true">Synthetic only</option>
          </select>
          <select aria-label="Sort" className="input" value={f.sort} onChange={set("sort")}>
            <option value="-started_at">Newest first</option><option value="started_at">Oldest first</option>
            <option value="-risk_score">Highest risk</option><option value="-command_count">Most commands</option>
          </select>
        </div>
      </Card>
      <Card>
        <QueryState q={q} empty={q.data?.total === 0 && "No sessions match."}>
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>Session</th><th>Started</th><th>Source</th><th>User</th><th>Events</th><th>Cmds</th><th>Risk</th><th /></tr></thead>
            <tbody>{q.data?.items.map((s) => (
              <tr key={s.id}>
                <td><Link to={`/sessions/${s.id}`} className="mono text-weft-400 hover:underline">{s.session_ref}</Link></td>
                <td className="mono whitespace-nowrap">{fmtTime(s.started_at)}</td>
                <td className="mono">{s.src_ip}</td>
                <td className="mono">{s.username ?? "—"}{s.login_success && " ✓"}</td>
                <td>{s.event_count}</td><td>{s.command_count}</td>
                <td><RiskBadge level={s.risk_level} score={s.risk_score} /></td>
                <td><SyntheticBadge show={s.is_synthetic} /></td>
              </tr>))}</tbody>
          </table></div>
          {q.data && <Pager page={page} pageSize={25} total={q.data.total} onPage={setPage} />}
        </QueryState>
      </Card>
    </>
  );
}
