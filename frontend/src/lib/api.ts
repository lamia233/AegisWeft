import axios, { AxiosError } from "axios";

const TOKEN_KEY = "aegisweft.token";
const WS_KEY = "aegisweft.workspace";

export const tokenStore = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => { sessionStorage.removeItem(TOKEN_KEY); sessionStorage.removeItem(WS_KEY); },
  workspace: () => sessionStorage.getItem(WS_KEY),
  setWorkspace: (id: string) => sessionStorage.setItem(WS_KEY, id),
};

export const api = axios.create({ baseURL: "/api/v1", timeout: 120_000 });

api.interceptors.request.use((cfg) => {
  const t = tokenStore.get();
  if (t) cfg.headers.Authorization = `Bearer ${t}`;
  const ws = tokenStore.workspace();
  if (ws) cfg.headers["X-Workspace-Id"] = ws;
  return cfg;
});

let onUnauthorized: (() => void) | null = null;
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn; };

api.interceptors.response.use(
  (r) => r,
  (err: AxiosError) => {
    if (err.response?.status === 401 && !String(err.config?.url).includes("/auth/")) onUnauthorized?.();
    return Promise.reject(err);
  },
);

export function errorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const body = err.response?.data as { error?: { message?: string; details?: { errors?: { loc: string[]; msg: string }[] } } } | undefined;
    const e = body?.error;
    if (e?.details?.errors?.length) return `${e.message}: ${e.details.errors.map((x) => `${x.loc.slice(1).join(".")} ${x.msg}`).join("; ")}`;
    if (e?.message) return e.message;
    if (!err.response) return "Cannot reach the AegisWeft API. Is the backend running on port 8000?";
    return `Request failed (${err.response.status})`;
  }
  return err instanceof Error ? err.message : "Unknown error";
}

export const get = async <T,>(url: string, params?: Record<string, unknown>) => (await api.get<T>(url, { params })).data;
export const post = async <T,>(url: string, body?: unknown, params?: Record<string, unknown>) =>
  (await api.post<T>(url, body, { params })).data;
export const patch = async <T,>(url: string, body?: unknown, params?: Record<string, unknown>) =>
  (await api.patch<T>(url, body, { params })).data;
export const del = async (url: string) => { await api.delete(url); };
export const upload = async <T,>(url: string, file: File, extra?: Record<string, string>) => {
  const fd = new FormData();
  fd.append("file", file);
  Object.entries(extra ?? {}).forEach(([k, v]) => fd.append(k, v));
  return (await api.post<T>(url, fd)).data;
};

export async function download(url: string, filename: string) {
  const r = await api.get(url, { responseType: "blob" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(r.data as Blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
