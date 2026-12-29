export interface HealthPosture {
  application: string;
  phase: string;
  overall_status: string;
  bootstrapped: boolean;
  sse_active_streams: number;
  registered_tools_count: number;
  configured_llm_count: number;
  frontier_openai_ready?: boolean;
  kill_chain_engine_ready?: boolean;
  packet_forge_ready?: boolean;
  whitebox_sast_dast_ready?: boolean;
  guarded_cli_ready?: boolean;
  schema_health: {
    connected: boolean;
    domain_tables_verified: number;
  };
  audit_chain: {
    valid: boolean;
    checked_entries: number;
    head_hash: string;
  };
  runner_mtls13_ok: boolean;
  runner_attestation?: {
    uid: number;
    postgres_unreachable_verified: boolean;
    echopost_oast_active?: boolean;
    mitm_ca_sha256: string;
  };
}

export interface Principal {
  user_id: string;
  username: string;
  role: 'admin' | 'operator' | 'viewer';
  session_id: string;
}

export interface WorkspaceSummary {
  id: string;
  name: string;
  description: string;
  scope_rule_count: number;
}

export interface ScopeRule {
  id: string;
  rule_effect: 'allow' | 'deny';
  target_kind: 'host_port' | 'domain' | 'wildcard' | 'cidr';
  pattern: string;
  port_lock?: number;
  notes: string;
}

export interface AssetRecord {
  id: string;
  workspace_id: string;
  asset_type: string;
  canonical_value: string;
  host: string;
  port?: number;
  enrichment_status: string;
  discovered_at: string;
}

export interface OperationRecord {
  id: string;
  workspace_id: string;
  name: string;
  goal_prompt: string;
  status: string;
  noise_profile: string;
  max_workers: number;
  budget_tokens_max: number;
  budget_tokens_used: number;
  budget_turns_max: number;
  budget_turns_used: number;
  created_at: string;
}

export interface ExplorationNode {
  id: string;
  operation_id: string;
  node_type: 'goal' | 'intent' | 'fact' | 'finding' | 'hint';
  status: string;
  title: string;
  body: string;
  prerequisite_facts?: string[];
  created_at: string;
}

export interface ExplorationEdge {
  id: string;
  from_node_id: string;
  to_node_id: string;
  edge_type: string;
}

export interface AnchorLink {
  node_id: string;
  asset_id: string;
}

export interface WorkerRunRecord {
  id: string;
  intent_node_id: string;
  status: string;
  budget_tokens_used: number;
  turns_used: number;
  summary: string;
  started_at: string;
}

export interface WorkerTraceStep {
  id: string;
  step_seq: number;
  tool_name: string;
  output_text: string;
  exit_code?: number;
  created_at: string;
}

export interface FindingRecord {
  id: string;
  case_id?: string;
  operation_id: string;
  asset_id?: string;
  title: string;
  severity: string;
  proof_markdown: string;
  retest_status: string;
  created_at: string;
}

export interface FindingCaseDetail {
  case: {
    id: string;
    title: string;
    cwe_id: string;
    severity: string;
    cvss_score: number;
    status: string;
    remediation_md: string;
  };
  findings: FindingRecord[];
}

export interface OperationGraphBundle {
  operation: OperationRecord;
  overview: {
    total_workspace_assets: number;
    untested_asset_count: number;
    coverage_percent: number;
    node_counts_by_type: Record<string, number>;
  };
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  anchors: AnchorLink[];
  assets: AssetRecord[];
  todolist: {
    round_number: number;
    items_json: unknown;
  };
  worker_runs: WorkerRunRecord[];
  findings: FindingRecord[];
}

export interface ApprovalItem {
  id: string;
  operation_id: string;
  tool_name: string;
  command_preview: string;
  script_sha256: string;
  judge_verdict: { verdict?: string; reason?: string };
  status: string;
  created_at: string;
}

export interface TrafficSummaryItem {
  id: string;
  capture_source: string;
  origin: string;
  port: number;
  method: string;
  path: string;
  status_code?: number;
  duration_ms: number;
  sensitive_headers_sealed_aes256gcm: boolean;
  created_at: string;
}

export interface TelemetryEvent {
  seq: number;
  event_type: string;
  operation_id?: string;
  role?: string;
  message: string;
  timestamp: string;
}

export interface PersonaRecord {
  id: string;
  workspace_id: string;
  name: string;
  privilege_tier: 'high' | 'low' | 'anonymous';
  header_keys: string[];
  created_at: string;
}

export interface BOLAVerdict {
  audit_id?: string;
  target_url: string;
  method: string;
  high_observation: { persona_name: string; status_code: number; byte_length: number; shannon_entropy: number };
  low_observation: { persona_name: string; status_code: number; byte_length: number; shannon_entropy: number };
  schema_similarity: number;
  vulnerable: boolean;
  severity: string;
  cwe: string;
  summary: string;
}

export interface BOLAAuditRow {
  id: string;
  target_url: string;
  method: string;
  high_persona: string;
  low_persona: string;
  high_status: number;
  low_status: number;
  schema_similarity: number;
  vulnerable: boolean;
  summary: string;
  created_at: string;
}

export interface OASTProbe {
  id: string;
  token: string;
  label: string;
  callback_url: string;
  hit_count: number;
  last_hit_at?: string;
  created_at: string;
}

export interface ChainStep {
  stage: number;
  phase_name: string;
  node_or_finding: string;
  mitre_technique: string;
  owasp_category: string;
  evidence_note: string;
}

export interface KillChain {
  id?: string;
  title: string;
  severity: string;
  composite_score: number;
  mitre_techniques: string[];
  owasp_categories: string[];
  steps: ChainStep[];
  narrative_md: string;
  source_mode: string;
}

export interface LogicHypothesis {
  id?: string;
  endpoint_url: string;
  cwe_id: string;
  owasp_category: string;
  priority: string;
  hypothesis_title: string;
  verification_plan: string;
  status: string;
}

export interface DiffLine {
  kind: 'same' | 'added' | 'removed';
  text: string;
}

export interface ForgeReplayResult {
  forge_run_id?: string;
  replay_traffic_id?: string;
  target_url: string;
  method: string;
  baseline_status: number;
  replay_status: number;
  status_changed: boolean;
  baseline_ms: number;
  replay_ms: number;
  byte_delta: number;
  sanitized_request: string;
  sanitized_response: string;
  diff_lines: DiffLine[];
}

export interface ForgeRunRow {
  id: string;
  target_url: string;
  method: string;
  baseline_status: number;
  replay_status: number;
  replay_ms: number;
  byte_delta: number;
  created_at: string;
}

export interface ExtractedRoute {
  filename: string;
  language: string;
  line: number;
  method: string;
  path: string;
  auth_protected: boolean;
  mapped_url?: string;
  fused_to_surface: boolean;
}

export interface SASTSinkFinding {
  filename: string;
  language: string;
  line: number;
  cwe: string;
  severity: string;
  title: string;
  snippet_scrubbed: string;
  verification_plan: string;
}

export interface WhiteboxFusionReport {
  scan_id?: string;
  files_analyzed: number;
  routes: ExtractedRoute[];
  unprotected_routes: number;
  sinks: SASTSinkFinding[];
  fused_asset_count: number;
  skipped_out_of_scope: number;
  hypotheses_seeded: number;
}

export interface WhiteboxScanRow {
  id: string;
  filename: string;
  language: string;
  base_origin: string;
  routes_discovered: number;
  unprotected_routes: number;
  sast_sinks_found: number;
  hypotheses_seeded: number;
  created_at: string;
}

export interface CLIExecResult {
  shell: 'linux' | 'powershell';
  command: string;
  status: 'executed' | 'pending_approval' | 'denied' | 'error';
  exit_code: number;
  output: string;
  traffic_synced?: number;
  approval_request_id?: string;
  script_sha256?: string;
  workspace_reset?: boolean;
  duration_ms: number;
}
