import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, Card, ErrorState, Notice, PageHeader, QueryState } from "../components/ui";
import { del, post, upload, get } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtTime } from "../lib/format";
import type { Doc } from "../lib/types";

export default function Knowledge() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [ns, setNs] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [query, setQuery] = useState("");
  const [searchNs, setSearchNs] = useState("trusted_docs");
  const docs = useQuery({ queryKey: ["docs", ns], queryFn: () => get<Doc[]>("/knowledge/documents", ns ? { namespace: ns } : undefined) });
  const refresh = () => qc.invalidateQueries({ queryKey: ["docs"] });
  const up = useMutation({ mutationFn: () => upload<Doc>("/knowledge/documents/upload", file!, title ? { title } : undefined), onSuccess: () => { setFile(null); setTitle(""); refresh(); } });
  const rm = useMutation({ mutationFn: (id: string) => del(`/knowledge/documents/${id}`), onSuccess: refresh });
  const search = useMutation({ mutationFn: () => post<{ method: string; results: { chunk_id: string; title: string; score: number; text: string }[] }>("/knowledge/search", { query, namespace: searchNs, k: 5 }) });
  return (
    <>
      <PageHeader title="Knowledge Base" subtitle="Trusted analyst documentation and untrusted attacker evidence are stored in separate namespaces." />
      <Notice color="slate">Retrieval uses lexical BM25 because no embedding/vector provider is configured. Uploaded files are parsed as text only (txt, md, json, csv, html, log); nothing is executed.</Notice>
      <div className="grid gap-4 lg:grid-cols-2">
        {can("knowledge:write") && <Card title="Upload trusted document">
          <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); if (file) up.mutate(); }}>
            <input aria-label="File" type="file" accept=".txt,.md,.markdown,.json,.csv,.html,.htm,.log" className="text-sm" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            <input aria-label="Title" className="input" placeholder="Title (optional)" value={title} onChange={(e) => setTitle(e.target.value)} />
            <button className="btn-primary" disabled={!file || up.isPending}>Upload</button>
            {up.error && <ErrorState error={up.error} />}
          </form>
        </Card>}
        <Card title="Search">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (query) search.mutate(); }}>
            <input aria-label="Query" className="input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search query" />
            <select aria-label="Namespace" className="input w-48" value={searchNs} onChange={(e) => setSearchNs(e.target.value)}><option value="trusted_docs">trusted_docs</option><option value="untrusted_evidence">untrusted_evidence</option></select>
            <button className="btn-primary">Search</button>
          </form>
          {search.error && <ErrorState error={search.error} />}
          {search.data && <ul className="mt-3 space-y-2">{search.data.results.length === 0 ? <li className="text-sm text-slate-400">No matches.</li> : search.data.results.map((r) => (
            <li key={r.chunk_id} className="rounded border border-ink-700 p-2 text-xs"><div className="mb-1 text-slate-300">{r.title} <span className="text-slate-500">score {r.score.toFixed(2)}</span></div><p className="line-clamp-4 text-slate-400">{r.text}</p></li>))}</ul>}
        </Card>
      </div>
      <Card title="Documents" className="mt-4" actions={<select aria-label="Filter namespace" className="input w-48" value={ns} onChange={(e) => setNs(e.target.value)}><option value="">All namespaces</option><option value="trusted_docs">trusted_docs</option><option value="untrusted_evidence">untrusted_evidence</option></select>}>
        <QueryState q={docs} empty={docs.data?.length === 0 && "No documents yet."}>
          <table className="table"><thead><tr><th>Title</th><th>Namespace</th><th>Source</th><th>Chunks</th><th>Added</th><th /></tr></thead>
            <tbody>{docs.data?.map((d) => <tr key={d.id}>
              <td>{d.title}<div className="mono text-[11px] text-slate-500">{d.content_sha256.slice(0, 16)}</div></td>
              <td><Badge color={d.namespace === "trusted_docs" ? "green" : "amber"}>{d.namespace}</Badge></td>
              <td>{d.source_type}</td><td>{d.chunk_count}</td><td className="mono">{fmtTime(d.created_at)}</td>
              <td>{can("knowledge:write") && <button className="btn-danger" onClick={() => confirm(`Delete "${d.title}"?`) && rm.mutate(d.id)}>Delete</button>}</td>
            </tr>)}</tbody></table>
        </QueryState>
      </Card>
    </>
  );
}
