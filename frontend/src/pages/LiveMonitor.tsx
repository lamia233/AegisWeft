import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, Notice, PageHeader, QueryState, SyntheticBadge } from "../components/ui";
import { get } from "../lib/api";
import { fmtTime } from "../lib/format";
import type { EventRow, Page } from "../lib/types";

export default function LiveMonitor() {
  const [paused, setPaused] = useState(false);
  const q = useQuery({ queryKey: ["live-events"], queryFn: () => get<Page<EventRow>>("/events", { page_size: 50 }), refetchInterval: paused ? false : 5000 });
  return (
    <>
      <PageHeader title="Live Attack Monitor" subtitle="Most recent ingested events, polled every 5 seconds. Attacker-supplied text is displayed as inert data."
        actions={<button className="btn-ghost" onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"} polling</button>} />
      <Notice color="slate">This view reflects whatever sensors have sent to the ingestion API. With no live Cowrie sensor configured it will only show imported or demo data.</Notice>
      <Card>
        <QueryState q={q} empty={q.data?.items.length === 0 && "No events ingested yet."}>
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Detail</th><th /></tr></thead>
            <tbody>{q.data?.items.map((e) => (
              <tr key={e.id}>
                <td className="mono whitespace-nowrap">{fmtTime(e.occurred_at)}</td>
                <td><Badge>{e.event_type}</Badge></td>
                <td className="mono">{e.src_ip}</td>
                <td className="mono max-w-md break-all">{e.command ?? e.url ?? (e.username ? `user=${e.username}` : e.message)}</td>
                <td className="whitespace-nowrap"><SyntheticBadge show={e.is_synthetic} /> <Link className="text-xs text-weft-400 hover:underline" to={`/sessions/${e.session_id}`}>session</Link></td>
              </tr>))}</tbody>
          </table></div>
        </QueryState>
      </Card>
    </>
  );
}
