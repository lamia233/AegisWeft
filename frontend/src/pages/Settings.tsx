import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Card, ErrorState, PageHeader, QueryState, StatusBadge } from "../components/ui";
import { del, get, patch, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import type { Integration, User } from "../lib/types";

export default function Settings() {
  const { can, me } = useAuth();
  const qc = useQueryClient();
  const health = useQuery({ queryKey: ["health"], queryFn: () => get<{ environment: string; database: string; integrations: Integration[]; notes: string[] }>("/system/health") });
  const users = useQuery({ queryKey: ["users"], enabled: can("users:manage"), queryFn: () => get<User[]>("/users") });
  const [nu, setNu] = useState({ email: "", display_name: "", password: "", role: "analyst" });
  const addUser = useMutation({ mutationFn: () => post("/users", nu), onSuccess: () => { setNu({ email: "", display_name: "", password: "", role: "analyst" }); qc.invalidateQueries({ queryKey: ["users"] }); } });
  const updUser = useMutation({ mutationFn: (v: { id: string; role?: string; is_active?: boolean }) => patch(`/users/${v.id}`, undefined, { ...(v.role && { role: v.role }), ...(v.is_active !== undefined && { is_active: v.is_active }) }), onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }) });
  const llmTest = useMutation({ mutationFn: () => post<{ state: string; detail?: string; latency_ms?: number }>("/system/llm/test") });
  const removeDemo = useMutation({ mutationFn: () => del("/system/demo-data"), onSuccess: () => qc.invalidateQueries() });
  return (
    <>
      <PageHeader title="Settings & System Health" subtitle={`Environment: ${health.data?.environment ?? "…"} · Database: ${health.data?.database ?? "…"}`} />
      <Card title="Integrations" actions={can("settings:manage") && <button className="btn-ghost" onClick={() => llmTest.mutate()} disabled={llmTest.isPending}>Test LLM connection</button>}>
        {llmTest.data && <p className="mb-2 text-sm">LLM test: <StatusBadge state={llmTest.data.state} /> {llmTest.data.detail} {llmTest.data.latency_ms && `${llmTest.data.latency_ms} ms`}</p>}
        <QueryState q={health}>
          <table className="table"><thead><tr><th>Component</th><th>State</th><th>Detail</th></tr></thead>
            <tbody>{health.data?.integrations.map((i) => <tr key={i.name}><td>{i.name}</td><td><StatusBadge state={i.state} /></td><td className="text-xs text-slate-400">{i.detail}</td></tr>)}</tbody></table>
          <ul className="mt-2 list-disc pl-5 text-xs text-slate-500">{health.data?.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        </QueryState>
      </Card>
      {can("users:manage") && <Card title="Users in this workspace" className="mt-4">
        <QueryState q={users}>
          <table className="table"><thead><tr><th>User</th><th>Role</th><th>Active</th></tr></thead>
            <tbody>{users.data?.map((u) => <tr key={u.id}><td>{u.display_name}<div className="text-xs text-slate-500">{u.email}</div></td>
              <td><select aria-label={`Role for ${u.email}`} className="input w-36" value={u.role} disabled={u.id === me?.user.id} onChange={(e) => updUser.mutate({ id: u.id, role: e.target.value })}>{["admin", "analyst", "researcher", "viewer"].map((r) => <option key={r}>{r}</option>)}</select></td>
              <td><input type="checkbox" aria-label={`Active ${u.email}`} checked={u.is_active} disabled={u.id === me?.user.id} onChange={(e) => updUser.mutate({ id: u.id, is_active: e.target.checked })} /></td></tr>)}</tbody></table>
        </QueryState>
        {updUser.error && <ErrorState error={updUser.error} />}
        <form className="mt-3 grid gap-2 sm:grid-cols-5" onSubmit={(e) => { e.preventDefault(); addUser.mutate(); }}>
          <input aria-label="New user name" className="input" required placeholder="Name" value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} />
          <input aria-label="New user email" className="input" required type="email" placeholder="Email" value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} />
          <input aria-label="New user password" className="input" required type="password" minLength={10} placeholder="Password (10+ chars)" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
          <select aria-label="New user role" className="input" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>{["admin", "analyst", "researcher", "viewer"].map((r) => <option key={r}>{r}</option>)}</select>
          <button className="btn-primary justify-center">Add user</button>
        </form>
        {addUser.error && <ErrorState error={addUser.error} />}
      </Card>}
      {can("settings:manage") && <Card title="Synthetic demo data" className="mt-4">
        <p className="mb-2 text-sm text-slate-400">Removes the synthetic demo sensor and all its sessions/events. Real data is not affected.</p>
        <button className="btn-danger" onClick={() => confirm("Remove all synthetic demo data?") && removeDemo.mutate()}>Remove demo data</button>
        {removeDemo.isSuccess && <span className="ml-2 text-sm text-weft-300">Removed.</span>}
      </Card>}
    </>
  );
}
