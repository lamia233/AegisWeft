import { useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { useState, type FormEvent } from "react";
import { z } from "zod";
import { ErrorState, Field, Loading } from "../components/ui";
import { get } from "../lib/api";
import { useAuth } from "../lib/auth";

const bootstrapSchema = z.object({
  display_name: z.string().min(1, "Name is required"),
  email: z.string().email("Enter a valid email"),
  password: z.string().min(10, "Password must be at least 10 characters"),
  workspace_name: z.string().min(1),
});

export default function Login() {
  const { login, bootstrap } = useAuth();
  const status = useQuery({ queryKey: ["bootstrap-status"], queryFn: () => get<{ needs_bootstrap: boolean }>("/auth/bootstrap-status") });
  const [form, setForm] = useState({ email: "", password: "", display_name: "", workspace_name: "Default Workspace" });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const setup = status.data?.needs_bootstrap;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      setBusy(true);
      if (setup) {
        const parsed = bootstrapSchema.safeParse(form);
        if (!parsed.success) throw new Error(parsed.error.issues[0].message);
        await bootstrap(parsed.data);
      } else await login(form.email, form.password);
    } catch (err) { setError(err); } finally { setBusy(false); }
  };
  const bind = (k: keyof typeof form) => ({ id: k, value: form[k], onChange: (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value }) });

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-3">
          <Radar className="text-weft-400" size={32} aria-hidden />
          <div><h1 className="text-lg font-semibold text-slate-100">AegisWeft</h1><p className="text-xs text-slate-400">Intelligence Woven with Trust</p></div>
        </div>
        {status.isLoading ? <Loading /> : status.error ? <ErrorState error={status.error} /> : (
          <form onSubmit={submit} className="card space-y-3" aria-label={setup ? "Create administrator" : "Sign in"}>
            <h2 className="text-sm font-semibold">{setup ? "Create the first local administrator" : "Local sign in"}</h2>
            {setup && <p className="text-xs text-slate-400">No users exist yet. This account is stored only in your local database.</p>}
            {setup && <Field label="Display name" htmlFor="display_name"><input className="input" {...bind("display_name")} /></Field>}
            <Field label="Email" htmlFor="email"><input className="input" type="email" autoComplete="username" {...bind("email")} /></Field>
            <Field label="Password" htmlFor="password"><input className="input" type="password" autoComplete={setup ? "new-password" : "current-password"} {...bind("password")} /></Field>
            {setup && <Field label="Workspace name" htmlFor="workspace_name"><input className="input" {...bind("workspace_name")} /></Field>}
            {error != null && <ErrorState error={error} />}
            <button className="btn-primary w-full justify-center" disabled={busy}>{busy ? "Please wait…" : setup ? "Create admin" : "Sign in"}</button>
          </form>
        )}
      </div>
    </div>
  );
}
