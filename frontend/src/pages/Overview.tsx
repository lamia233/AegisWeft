import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, ErrorState, Notice, PageHeader, QueryState, Stat } from "../components/ui";
import { get, post } from "../lib/api";
import { useAuth } from "../lib/auth";

export interface Stats {
  sessions: number; synthetic_sessions: number; events: number; synthetic_events: number; events_24h: number; sensors: number;
  unique_source_ips: number; successful_logins: number; risk_levels: Record<string, number>;
  top_source_ips: { ip: string; sessions: number }[]; top_commands: { command: string; count: number }[];
  event_types: Record<string, number>; events_by_hour: { hour: string; count: number }[];
}
export const chartTheme = { stroke: "#4fd1aa", grid: "#1d2d35", text: "#94a3b8" };
const tooltipStyle = { contentStyle: { background: "#0f181c", border: "1px solid #2a3f49", fontSize: 12 } };

export default function Overview() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["stats"], queryFn: () => get<Stats>("/dashboard/stats") });
  const demo = useMutation({ mutationFn: () => post("/system/demo-data"), onSuccess: () => qc.invalidateQueries() });
  const s = q.data;
  return (
    <>
      <PageHeader title="Overview" subtitle="Honeypot activity in this workspace. Counts come directly from the local database."
        actions={can("settings:manage") && <button className="btn-ghost" onClick={() => demo.mutate()} disabled={demo.isPending}>{demo.isPending ? "Loading…" : "Load synthetic demo data"}</button>} />
      {demo.error && <ErrorState error={demo.error} />}
      <QueryState q={q}>
        {s && <>
          {s.synthetic_sessions > 0 && <Notice color="violet">{s.synthetic_sessions} of {s.sessions} sessions are SYNTHETIC demo data, not real attacks.</Notice>}
          {s.sessions === 0 && <Notice color="slate">No events yet. Register a sensor and ingest Cowrie logs, or load the clearly-labelled synthetic demo data.</Notice>}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label="Sessions" value={s.sessions} hint={`${s.synthetic_sessions} synthetic`} />
            <Stat label="Events" value={s.events} hint={`${s.events_24h} ingested in last 24h`} />
            <Stat label="Unique source IPs" value={s.unique_source_ips} />
            <Stat label="Successful logins" value={s.successful_logins} hint="Honeypot shells granted" />
          </div>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <Card title="Events per hour (UTC)">
              <div className="h-56"><ResponsiveContainer><AreaChart data={s.events_by_hour.map((h) => ({ ...h, hour: h.hour.slice(5, 13) }))}>
                <CartesianGrid stroke={chartTheme.grid} /><XAxis dataKey="hour" stroke={chartTheme.text} fontSize={11} /><YAxis stroke={chartTheme.text} fontSize={11} allowDecimals={false} />
                <Tooltip {...tooltipStyle} /><Area dataKey="count" stroke={chartTheme.stroke} fill={chartTheme.stroke} fillOpacity={0.15} />
              </AreaChart></ResponsiveContainer></div>
            </Card>
            <Card title="Sessions by heuristic risk level">
              <div className="h-56"><ResponsiveContainer><BarChart data={Object.entries(s.risk_levels).map(([level, n]) => ({ level, n }))}>
                <CartesianGrid stroke={chartTheme.grid} /><XAxis dataKey="level" stroke={chartTheme.text} fontSize={11} /><YAxis stroke={chartTheme.text} fontSize={11} allowDecimals={false} />
                <Tooltip {...tooltipStyle} /><Bar dataKey="n" fill={chartTheme.stroke} />
              </BarChart></ResponsiveContainer></div>
            </Card>
            <Card title="Top source IPs">
              <table className="table"><thead><tr><th>IP</th><th>Sessions</th></tr></thead>
                <tbody>{s.top_source_ips.map((r) => <tr key={r.ip}><td className="mono">{r.ip}</td><td>{r.sessions}</td></tr>)}</tbody></table>
            </Card>
            <Card title="Top command programs">
              <table className="table"><thead><tr><th>Program</th><th>Count</th></tr></thead>
                <tbody>{s.top_commands.map((r) => <tr key={r.command}><td className="mono">{r.command}</td><td>{r.count}</td></tr>)}</tbody></table>
            </Card>
          </div>
        </>}
      </QueryState>
    </>
  );
}
