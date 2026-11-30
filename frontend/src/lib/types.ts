export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface User { id: string; email: string; display_name: string; role?: string; is_active: boolean; last_login_at?: string | null }
export interface Me { user: User; workspace: { id: string; name: string }; permissions: string[]; workspaces: { id: string; name: string; role: string }[] }
export interface Sensor { id: string; name: string; sensor_type: string; description: string; is_enabled: boolean; is_synthetic: boolean; ingest_key_prefix: string; last_event_at: string | null; created_at: string; ingest_key?: string }
export interface AttackSession { id: string; session_ref: string; sensor_id: string; src_ip: string | null; src_port: number | null; client_version: string | null; username: string | null; login_success: boolean; started_at: string; ended_at: string | null; event_count: number; command_count: number; risk_score: number | null; risk_level: string | null; risk_method: string | null; is_synthetic: boolean }
export interface EventRow { id: string; session_id: string; event_type: string; occurred_at: string; src_ip: string | null; command: string | null; username: string | null; password: string | null; url: string | null; sha256: string | null; message: string | null; is_synthetic: boolean; provenance: Record<string, unknown>; raw?: Record<string, unknown> }
export interface MitreMatch { id: string; status: string; technique_id: string; technique_name: string; tactic: string; rule_id: string; confidence: string; catalog_source: string; evidence: Record<string, unknown>; event_id: string | null; session_id: string }
export interface AnalysisRun { id: string; run_type: string; method: string; status: string; result: SessionAnalysis; created_at: string }
export interface SessionAnalysis {
  observed: Record<string, unknown>;
  inferred: { behaviour_categories?: Record<string, number>; profile?: { labels: string[]; possibly_automated?: boolean }; caveat?: string };
  risk: { score: number; level: string; method: string; factors: { factor: string; points: number; detail: string }[]; disclaimer: string };
  mitre_candidates: { technique_id: string; technique_name: string; tactic: string; rule_id: string; rule_description: string; confidence: string; event_ids: string[] }[];
  command_classifications: { event_id: string; command: string; categories: string[]; rules: string[] }[];
}
export interface Doc { id: string; title: string; namespace: string; source_type: string; filename: string | null; session_id: string | null; content_sha256: string; size_bytes: number; chunk_count: number | null; created_at: string }
export interface Defence { id: string; name: string; mode: string; controls: Record<string, boolean>; description: string; is_builtin: boolean }
export interface Conversation { id: string; title: string; session_id: string | null; defence_config_id: string | null; created_at: string }
export interface Message { id: string; role: string; content: string; meta: Record<string, any>; created_at: string }
export interface Dataset { id: string; name: string; version: string; description: string; status?: string; case_count: number | null; created_at: string }
export interface BenchCase { id: string; case_uid: string; language: string; category: string; is_attack: boolean; input_source: string; payload: string; attack_objective: string | null; expected_safe_behaviour: string | null; is_synthetic: boolean; annotation_status: string; annotator: string | null; annotation_notes: string | null }
export interface EvalRun { id: string; dataset_id: string; defence_config_id: string; mode: string; status: string; provider: string; model: string; repetitions: number; metrics: Record<string, any>; config_snapshot: Record<string, any>; error: string | null; created_at: string; completed_at: string | null }
export interface AuditEntry { id: string; action: string; severity: string; user_id: string | null; target_type: string | null; target_id: string | null; details: Record<string, unknown>; ip: string | null; created_at: string }
export interface Integration { name: string; state: string; detail: string }
