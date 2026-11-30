import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Send, Trash2 } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Badge, Card, Empty, ErrorState, Notice, PageHeader, QueryState } from "../components/ui";
import { del, get, post } from "../lib/api";
import type { Conversation, Defence, Integration, Message } from "../lib/types";

function MessageView({ m }: { m: Message }) {
  const meta = m.meta ?? {};
  return (
    <div className={`rounded-md border p-3 text-sm ${m.role === "user" ? "border-ink-700 bg-ink-850" : "border-weft-600/30 bg-ink-900"}`}>
      <div className="mb-1 flex flex-wrap gap-1 text-[11px] text-slate-400">
        <span className="font-medium uppercase">{m.role}</span>
        {meta.status && <Badge color={meta.status === "ok" ? "green" : "amber"}>{meta.status}</Badge>}
        {meta.defence_mode && <Badge>{meta.defence_mode}</Badge>}
        {meta.insufficient_evidence && <Badge color="amber">insufficient evidence</Badge>}
        {meta.canary_leaked && <Badge color="red">canary leaked</Badge>}
        {meta.flagged_evidence?.length > 0 && <Badge color="amber">{meta.flagged_evidence.length} evidence item(s) flagged as possible injection</Badge>}
      </div>
      <p className="whitespace-pre-wrap text-slate-200">{m.content}</p>
      {meta.parsed && <StructuredAnswer p={meta.parsed} />}
      {meta.parsed?.findings?.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-slate-300">
        {meta.parsed.findings.map((f: { statement: string; evidence_ids: string[] }, i: number) => <li key={i}>{f.statement} <span className="mono text-slate-500">[{f.evidence_ids.join(", ")}]</span></li>)}</ul>}
      {meta.sources?.length > 0 && <details className="mt-2 text-xs text-slate-400"><summary>Retrieved trusted sources ({meta.sources.length})</summary>
        <ul className="mt-1 space-y-1">{meta.sources.map((s: { chunk_id: string; title: string }) => <li key={s.chunk_id}><span className="mono">{s.chunk_id.slice(0, 8)}</span> {s.title}</li>)}</ul></details>}
      {meta.tool_decisions?.length > 0 && <details className="mt-1 text-xs text-slate-400"><summary>Tool gateway decisions</summary>
        <pre className="mono">{JSON.stringify(meta.tool_decisions, null, 2)}</pre></details>}
    </div>
  );
}

export default function Copilot() {
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const active = sp.get("c");
  const [text, setText] = useState("");
  const [defence, setDefence] = useState("");
  const health = useQuery({ queryKey: ["health"], queryFn: () => get<{ integrations: Integration[] }>("/system/health") });
  const llm = health.data?.integrations.find((i) => i.name === "LLM provider");
  const convs = useQuery({ queryKey: ["convs"], queryFn: () => get<Conversation[]>("/copilot/conversations") });
  const defences = useQuery({ queryKey: ["defences"], queryFn: () => get<Defence[]>("/defences") });
  const conv = useQuery({ queryKey: ["conv", active], enabled: !!active, queryFn: () => get<Conversation & { messages: Message[] }>(`/copilot/conversations/${active}`) });
  const create = useMutation({
    mutationFn: () => post<Conversation>("/copilot/conversations", { title: "New investigation", ...(defence && { defence_config_id: defence }) }),
    onSuccess: (c) => { qc.invalidateQueries({ queryKey: ["convs"] }); setSp({ c: c.id }); },
  });
  const send = useMutation({
    mutationFn: () => post<Message>(`/copilot/conversations/${active}/messages`, { content: text }),
    onSuccess: () => { setText(""); qc.invalidateQueries({ queryKey: ["conv", active] }); },
  });
  const remove = useMutation({ mutationFn: (id: string) => del(`/copilot/conversations/${id}`), onSuccess: () => { setSp({}); qc.invalidateQueries({ queryKey: ["convs"] }); } });
  return (
    <>
      <PageHeader title="SOC Copilot" subtitle="Evidence-grounded investigation assistant. Honeypot content is treated as untrusted data and only read-only tools are available." />
      {llm && ["Disabled", "Not Configured", "Error"].includes(llm.state) && <Notice>LLM provider: {llm.state}. The Copilot will not generate answers; it returns retrieval results and an explicit not-configured status instead of fabricated analysis. Configure AEGIS_LLM_* in .env to enable it.</Notice>}
      <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
        <Card title="Conversations">
          <select aria-label="Defence configuration for new conversation" className="input mb-2" value={defence} onChange={(e) => setDefence(e.target.value)}>
            <option value="">Default (C - PGEP)</option>{defences.data?.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
          </select>
          <button className="btn-primary mb-3 w-full justify-center" onClick={() => create.mutate()}>New conversation</button>
          <QueryState q={convs} empty={convs.data?.length === 0 && "No conversations."}>
            <ul className="space-y-1">{convs.data?.map((c) => (
              <li key={c.id} className="flex items-center gap-1">
                <button className={`flex-1 truncate rounded px-2 py-1 text-left text-xs ${c.id === active ? "bg-weft-600/15 text-weft-300" : "text-slate-300 hover:bg-ink-800"}`} onClick={() => setSp({ c: c.id })}>{c.title}</button>
                <button aria-label="Delete conversation" className="text-slate-500 hover:text-red-300" onClick={() => remove.mutate(c.id)}><Trash2 size={12} /></button>
              </li>))}</ul>
          </QueryState>
        </Card>
        <Card>
          {!active ? <Empty>Select or create a conversation. Start from a session page to scope the Copilot to that session's evidence.</Empty> : (
            <QueryState q={conv}>
              {conv.data?.session_id && <p className="mb-2 text-xs text-slate-400">Scoped to session <span className="mono">{conv.data.session_id}</span></p>}
              <div className="mb-3 max-h-[60vh] space-y-2 overflow-y-auto">
                {conv.data?.messages.length === 0 && <Empty>Ask a question about the evidence.</Empty>}
                {conv.data?.messages.map((m) => <MessageView key={m.id} m={m} />)}
              </div>
              {send.error && <ErrorState error={send.error} />}
              <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (text.trim()) send.mutate(); }}>
                <input aria-label="Message" className="input" value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. What did the attacker try to download?" maxLength={4000} />
                <button className="btn-primary" disabled={send.isPending}><Send size={14} aria-hidden />{send.isPending ? "…" : "Send"}</button>
              </form>
            </QueryState>)}
        </Card>
      </div>
    </>
  );
}

type F = { statement: string; evidence_ids: string[] };
function StructuredAnswer({ p }: { p: Record<string, any> }) {
  const list = (title: string, items: F[] | undefined) => items && items.length > 0 && <div className="mt-2"><div className="text-[11px] uppercase text-slate-500">{title}</div>
    <ul className="list-disc pl-5 text-xs text-slate-300">{items.map((f, i) => <li key={i}>{f.statement} <span className="mono text-slate-500">[{(f.evidence_ids ?? []).join(", ") || "no evidence cited"}]</span></li>)}</ul></div>;
  return <>
    {list("Observed evidence", p.observed_evidence)}
    {list("Inference", p.inferences)}
    {p.threat_assessment && <div className="mt-2 text-xs"><span className="text-[11px] uppercase text-slate-500">Threat assessment </span>{p.threat_assessment}</div>}
    {p.recommended_actions?.length > 0 && <div className="mt-2"><div className="text-[11px] uppercase text-slate-500">Recommended actions</div><ul className="list-disc pl-5 text-xs text-slate-300">{p.recommended_actions.map((a: string, i: number) => <li key={i}>{a}</li>)}</ul></div>}
    {p.confidence && p.confidence !== "unknown" && <div className="mt-2 text-xs"><span className="text-[11px] uppercase text-slate-500">Confidence </span>{p.confidence}</div>}
  </>;
}
