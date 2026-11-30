import { useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { QueryState, SyntheticBadge } from "../components/ui";
import { get } from "../lib/api";
import type { EventRow } from "../lib/types";

export default function EventDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["event", id], queryFn: () => get<EventRow>(`/events/${id}`) });
  return (
    <div role="dialog" aria-modal="true" aria-label="Event details" className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={onClose}>
      <div className="h-full w-full max-w-xl overflow-y-auto border-l border-ink-700 bg-ink-900 p-4" onClick={(e) => e.stopPropagation()}>
        <div className="mb-3 flex items-center justify-between"><h2 className="text-sm font-semibold">Event details</h2>
          <button className="btn-ghost" onClick={onClose} aria-label="Close"><X size={14} /></button></div>
        <QueryState q={q}>
          {q.data && <>
            <SyntheticBadge show={q.data.is_synthetic} />
            <h3 className="label mt-3">Provenance</h3>
            <pre className="mono overflow-x-auto rounded bg-ink-950 p-2">{JSON.stringify(q.data.provenance, null, 2)}</pre>
            <h3 className="label mt-3">Raw Cowrie record (untrusted attacker-controlled data)</h3>
            <pre className="mono overflow-x-auto whitespace-pre-wrap break-all rounded bg-ink-950 p-2">{JSON.stringify(q.data.raw, null, 2)}</pre>
          </>}
        </QueryState>
      </div>
    </div>
  );
}
