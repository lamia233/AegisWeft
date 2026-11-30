import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { Loading } from "./components/ui";
import { useAuth } from "./lib/auth";
import Analytics from "./pages/Analytics";
import AuditLogs from "./pages/AuditLogs";
import Benchmark from "./pages/Benchmark";
import Copilot from "./pages/Copilot";
import EvalLab from "./pages/EvalLab";
import Knowledge from "./pages/Knowledge";
import LiveMonitor from "./pages/LiveMonitor";
import Login from "./pages/Login";
import Mitre from "./pages/Mitre";
import Overview from "./pages/Overview";
import Sensors from "./pages/Sensors";
import SessionDetail from "./pages/SessionDetail";
import Sessions from "./pages/Sessions";
import Settings from "./pages/Settings";
import ThreatIntel from "./pages/ThreatIntel";
import Timeline from "./pages/Timeline";

export default function App() {
  const { me, loading } = useAuth();
  if (loading) return <Loading label="Starting AegisWeft…" />;
  if (!me) return <Routes><Route path="*" element={<Login />} /></Routes>;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="live" element={<LiveMonitor />} />
        <Route path="sessions" element={<Sessions />} />
        <Route path="sessions/:id" element={<SessionDetail />} />
        <Route path="timeline" element={<Timeline />} />
        <Route path="intel" element={<ThreatIntel />} />
        <Route path="mitre" element={<Mitre />} />
        <Route path="copilot" element={<Copilot />} />
        <Route path="knowledge" element={<Knowledge />} />
        <Route path="lab" element={<EvalLab />} />
        <Route path="benchmark" element={<Benchmark />} />
        <Route path="analytics" element={<Analytics />} />
        <Route path="sensors" element={<Sensors />} />
        <Route path="audit" element={<AuditLogs />} />
        <Route path="settings" element={<Settings />} />
        <Route path="login" element={<Navigate to="/" replace />} />
        <Route path="*" element={<div className="text-slate-400">Page not found.</div>} />
      </Route>
    </Routes>
  );
}
