import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, Card, PageHeader, Pager, QueryState } from "../components/ui";
import { get } from "../lib/api";
import { fmtTime } from "../lib/format";
import type { AuditEntry, Page } from "../lib/types";

export default function AuditLogs() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const [severity, setSeverity] = useState("");
  const params = { page, page_size: 50, ...(action && { action }), ...(severity && { severity }) };
  const q = useQuery({ queryKey: ["audit", params], queryFn: () => get<Page<AuditEntry>>("/audit", params) });
  return (
    <>
      <PageHeader title="Audit Logs" subtitle="Security-relevant actions in this workspace, including Copilot defence decisions. Sensitive values are redacted." />
      <Card className="mb-4"><div className="flex flex-wrap gap-2">
        <input aria-label="Action prefix" className="input max-w-xs" placeholder="Action prefix, e.g. auth. or pgep." value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} />
        <select aria-label="Severity" className="input max-w-[10rem]" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}><option value="">Any severity</option><option>info</option><option>warning</option><option>critical</option></select>
      </div></Card>
      <Card>
        <QueryState q={q} empty={q.data?.total === 0 && "No audit entries."}>
          <div className="overflow-x-auto"><table className="table"><thead><tr><th>Time</th><th>Action</th><th>Severity</th><th>Target</th><th>Details</th></tr></thead>
            <tbody>{q.data?.items.map((a) => <tr key={a.id}><td className="mono whitespace-nowrap">{fmtTime(a.created_at)}</td><td className="mono">{a.action}</td>
              <td><Badge color={a.severity === "info" ? "slate" : a.severity === "warning" ? "amber" : "red"}>{a.severity}</Badge></td>
              <td className="mono text-xs">{a.target_type}{a.target_id && `:${a.target_id.slice(0, 8)}`}</td>
              <td className="mono max-w-md break-all text-slate-400">{JSON.stringify(a.details)}</td></tr>)}</tbody></table></div>
          {q.data && <Pager page={page} pageSize={50} total={q.data.total} onPage={setPage} />}
        </QueryState>
      </Card>
    </>
  );
}
