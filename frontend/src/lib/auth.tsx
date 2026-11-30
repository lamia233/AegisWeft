import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { get, post, setUnauthorizedHandler, tokenStore } from "./api";
import type { Me } from "./types";

interface AuthState {
  me: Me | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  bootstrap: (body: { email: string; password: string; display_name: string; workspace_name: string }) => Promise<void>;
  logout: () => void;
  can: (perm: string) => boolean;
  switchWorkspace: (id: string) => void;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const qc = useQueryClient();

  const loadMe = useCallback(async () => {
    if (!tokenStore.get()) { setMe(null); setLoading(false); return; }
    try {
      const m = await get<Me>("/auth/me");
      tokenStore.setWorkspace(m.workspace.id);
      setMe(m);
    } catch { tokenStore.clear(); setMe(null); }
    finally { setLoading(false); }
  }, []);

  const logout = useCallback(() => { tokenStore.clear(); setMe(null); qc.clear(); }, [qc]);

  useEffect(() => { setUnauthorizedHandler(logout); void loadMe(); }, [loadMe, logout]);

  const accept = async (token: string) => { tokenStore.set(token); setLoading(true); await loadMe(); };

  const value: AuthState = {
    me, loading, logout,
    login: async (email, password) => accept((await post<{ access_token: string }>("/auth/login", { email, password })).access_token),
    bootstrap: async (body) => accept((await post<{ access_token: string }>("/auth/bootstrap", body)).access_token),
    can: (perm) => !!me?.permissions.includes(perm),
    switchWorkspace: (id) => { tokenStore.setWorkspace(id); qc.clear(); setLoading(true); void loadMe(); },
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
