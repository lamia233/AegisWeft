import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Card, Notice, PageHeader, QueryState } from "../components/ui";
import { get } from "../lib/api";

interface Tech { technique_id: string; name: string; tactics: string[]; url: string; description: string; session_count: number }

export default function Mitre() {
  const q = useQuery({ queryKey: ["mitre"], queryFn: () => get<{ catalog_source: string; techniques: Tech[] }>("/mitre/techniques") });
  const [sel, setSel] = useState<Tech | null>(null);
  const tactics = [...new Set(q.data?.techniques.flatMap((t) => t.tactics))];
  return (
    <>
      <PageHeader title="MITRE ATT&CK Explorer" subtitle="Techniques in the loaded catalog, with the number of sessions holding a rule-based candidate mapping." />
      <Notice color="slate">Counts reflect candidate mappings produced by transparent rules, not confirmed adversary attribution. Catalog: {q.data?.catalog_source ?? "…"}.</Notice>
      <QueryState q={q}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {tactics.map((tac) => (
            <Card key={tac} title={tac}>
              <ul className="space-y-1">{q.data?.techniques.filter((t) => t.tactics.includes(tac)).map((t) => (
                <li key={t.technique_id}>
                  <button onClick={() => setSel(t)} className={`w-full rounded border px-2 py-1 text-left text-xs ${t.session_count ? "border-weft-600/60 bg-weft-600/10 text-weft-300" : "border-ink-700 text-slate-400"}`}>
                    <span className="mono">{t.technique_id}</span> {t.name}{t.session_count > 0 && <span className="float-right">{t.session_count}</span>}
                  </button>
                </li>))}</ul>
            </Card>))}
        </div>
        {sel && <Card title={`${sel.technique_id} · ${sel.name}`} className="mt-4">
          <p className="text-sm text-slate-300">{sel.description || "No description in the curated subset."}</p>
          <p className="mt-2 text-xs text-slate-400">Sessions with candidate mapping: {sel.session_count}</p>
          <a className="mt-2 inline-block text-xs text-weft-400 hover:underline" href={sel.url} target="_blank" rel="noreferrer noopener">View on attack.mitre.org</a>
        </Card>}
      </QueryState>
    </>
  );
}
