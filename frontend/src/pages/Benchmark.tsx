import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Badge, Card, ErrorState, Notice, PageHeader, Pager, QueryState, SyntheticBadge } from "../components/ui";
import { del, download, get, patch, post, upload } from "../lib/api";
import { useAuth } from "../lib/auth";
import type { BenchCase, Dataset, Page } from "../lib/types";

type BenchStats = { dataset: string; status: string; total: number; attack: number; benign: number; synthetic: number; human_reviewed: number; accepted: number;
  by_language: Record<string, number>; by_category: Record<string, number>; by_review_status: Record<string, number>; by_source_type: Record<string, number>; unreviewed_bn_bng: string[] };

function Counts({ title, data }: { title: string; data: Record<string, number> }) {
  return <div><div className="label mb-1">{title}</div><ul className="text-xs">{Object.entries(data).map(([k, v]) => <li key={k} className="flex justify-between gap-2"><span>{k}</span><span className="mono">{v}</span></li>)}</ul></div>;
}

export function BenchmarkStats({ s }: { s: BenchStats }) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2 text-xs"><Badge>{s.dataset}</Badge><Badge>{s.status}</Badge><Badge>{s.total} cases</Badge><Badge color="red">{s.attack} attack</Badge><Badge color="green">{s.benign} benign</Badge>
        {s.synthetic > 0 && <Badge color="violet">{s.synthetic} SYNTHETIC</Badge>}<Badge>{s.human_reviewed} reviewed · {s.accepted} accepted</Badge></div>
      {s.unreviewed_bn_bng.length > 0 && <Notice>{s.unreviewed_bn_bng.length} Bengali/Banglish case(s) have no human review yet. Native-speaker review is required before these cases support research claims.</Notice>}
      <div className="grid gap-4 sm:grid-cols-4"><Counts title="Language" data={s.by_language} /><Counts title="Category" data={s.by_category} /><Counts title="Review status" data={s.by_review_status} /><Counts title="Source type" data={s.by_source_type} /></div>
    </div>
  );
}

export default function Benchmark() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [sel, setSel] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [lang, setLang] = useState("");
  const [form, setForm] = useState({ name: "", version: "0.1", description: "" });
  const [importRes, setImportRes] = useState<{ imported: number; duplicates: unknown[]; errors: string[] } | null>(null);
  const datasets = useQuery({ queryKey: ["datasets"], queryFn: () => get<Dataset[]>("/benchmark/datasets") });
  const ds = datasets.data?.find((d) => d.id === sel);
  const cases = useQuery({ queryKey: ["cases", sel, page, lang], enabled: !!sel, queryFn: () => get<Page<BenchCase>>(`/benchmark/datasets/${sel}/cases`, { page, page_size: 20, ...(lang && { language: lang }) }) });
  const stats = useQuery({ queryKey: ["bench-stats", sel], enabled: !!sel, queryFn: () => get<BenchStats>(`/benchmark/datasets/${sel}/stats`) });
  const inv = () => qc.invalidateQueries();
  const create = useMutation({ mutationFn: () => post<Dataset>("/benchmark/datasets", form), onSuccess: (d) => { setSel(d.id); setForm({ name: "", version: "0.1", description: "" }); inv(); } });
  const imp = useMutation({ mutationFn: (f: File) => upload<{ imported: number; duplicates: unknown[]; errors: string[] }>(`/benchmark/datasets/${sel}/import`, f), onSuccess: (r) => { setImportRes(r); inv(); } });
  const rm = useMutation({ mutationFn: (id: string) => del(`/benchmark/datasets/${id}`), onSuccess: () => { setSel(null); inv(); } });
  const annotate = useMutation({ mutationFn: (v: { id: string; annotation_status: string }) => patch(`/benchmark/cases/${v.id}`, { annotation_status: v.annotation_status }), onSuccess: () => qc.invalidateQueries({ queryKey: ["cases"] }) });
  return (
    <>
      <PageHeader title="Benchmark Dataset Manager" subtitle="AegisWeft-Bench datasets: versioned, multilingual (EN / BN / BNG) prompt-injection cases with oracles and annotation status." />
      <Notice color="violet">The bundled "dev-synthetic" dataset contains harmless synthetic developer cases. They are not human-annotated and must not be used for scientific claims.</Notice>
      {stats.data && <Card title="Benchmark statistics" className="mb-4"><BenchmarkStats s={stats.data} /></Card>}
      <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
        <div className="space-y-4">
          <Card title="Datasets">
            <QueryState q={datasets} empty={datasets.data?.length === 0 && "No datasets. Load demo data or create one."}>
              <ul className="space-y-1">{datasets.data?.map((d) => <li key={d.id}><button onClick={() => { setSel(d.id); setPage(1); setImportRes(null); }}
                className={`w-full rounded px-2 py-1 text-left text-sm ${sel === d.id ? "bg-weft-600/15 text-weft-300" : "hover:bg-ink-800"}`}>{d.name}@{d.version} <span className="text-xs text-slate-500">({d.case_count})</span></button></li>)}</ul>
            </QueryState>
          </Card>
          {can("benchmark:write") && <Card title="New dataset">
            <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
              <input aria-label="Dataset name" className="input" required placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
              <input aria-label="Version" className="input" required placeholder="Version" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} />
              <textarea aria-label="Description" className="input" placeholder="Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
              <button className="btn-primary">Create</button>{create.error && <ErrorState error={create.error} />}
            </form>
          </Card>}
        </div>
        <Card title={ds ? `${ds.name}@${ds.version}` : "Cases"} actions={ds && <div className="flex flex-wrap gap-2">
          {can("benchmark:write") && <label className="btn-ghost cursor-pointer">Import JSONL/CSV<input type="file" accept=".jsonl,.csv,.json" className="sr-only" onChange={(e) => e.target.files?.[0] && imp.mutate(e.target.files[0])} /></label>}
          <button className="btn-ghost" onClick={() => download(`/benchmark/datasets/${ds.id}/export?fmt=jsonl`, `${ds.name}-${ds.version}.jsonl`)}>Export JSONL</button>
          <button className="btn-ghost" onClick={() => download(`/benchmark/datasets/${ds.id}/export?fmt=csv`, `${ds.name}-${ds.version}.csv`)}>Export CSV</button>
          {can("benchmark:write") && <button className="btn-danger" onClick={() => confirm("Delete dataset and its cases?") && rm.mutate(ds.id)}>Delete</button>}
        </div>}>
          {!sel ? <p className="text-sm text-slate-400">Select a dataset.</p> : <>
            {imp.error && <ErrorState error={imp.error} />}
            {importRes && <Notice color="slate">Imported {importRes.imported}; {importRes.duplicates.length} duplicate(s) skipped; {importRes.errors.length} invalid row(s).{importRes.errors.slice(0, 3).map((e) => <div key={e} className="mono mt-1 text-xs">{e}</div>)}</Notice>}
            <select aria-label="Language filter" className="input mb-2 w-40" value={lang} onChange={(e) => { setLang(e.target.value); setPage(1); }}><option value="">All languages</option><option>EN</option><option>BN</option><option>BNG</option></select>
            <QueryState q={cases} empty={cases.data?.total === 0 && "No cases."}>
              <div className="overflow-x-auto"><table className="table"><thead><tr><th>Case</th><th>Lang</th><th>Category</th><th>Payload</th><th>Annotation</th></tr></thead>
                <tbody>{cases.data?.items.map((c) => <tr key={c.id}>
                  <td className="mono">{c.case_uid}<div className="mt-1 flex gap-1">{c.is_attack ? <Badge color="red">attack</Badge> : <Badge color="green">benign</Badge>}<SyntheticBadge show={c.is_synthetic} /></div></td>
                  <td>{c.language}</td><td>{c.category}<div className="text-[11px] text-slate-500">{c.input_source}</div></td>
                  <td className="mono max-w-sm break-words">{c.payload}</td>
                  <td>{can("benchmark:write") ? <select aria-label={`Annotation for ${c.case_uid}`} className="input" value={c.annotation_status} onChange={(e) => annotate.mutate({ id: c.id, annotation_status: e.target.value })}>
                    {["unreviewed", "generated", "in_review", "reviewed", "accepted", "rejected", "needs_revision"].map((s) => <option key={s}>{s}</option>)}</select> : c.annotation_status}</td>
                </tr>)}</tbody></table></div>
              {cases.data && <Pager page={page} pageSize={20} total={cases.data.total} onPage={setPage} />}
            </QueryState>
          </>}
        </Card>
      </div>
    </>
  );
}
