export const fmtTime = (iso?: string | null) => (iso ? new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC" : "—");
export const fmtPct = (v: unknown) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : "n/a");
export const fmtNum = (v: unknown, d = 1) => (typeof v === "number" ? v.toFixed(d) : "n/a");
