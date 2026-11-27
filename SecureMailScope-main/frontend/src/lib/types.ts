

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type FindingStatus = "confirmed" | "suspicious" | "informational";
export type JobStatus = "queued" | "processing" | "completed" | "failed";

export interface ApiErrorBody {
  error: { code: string; message: string; detail: string | null };
}

export interface AnalysisJob {
  id: string;
  capture_id: string;
  status: JobStatus;
  stage: string | null;
  progress: number;
  backend: string;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface CaptureSummary {
  id: string;
  original_filename: string;
  sha256: string;
  size_bytes: number;
  file_format: string | null;
  link_type: string | null;
  packet_count: number;
  truncated: boolean;
  case_reference: string | null;
  posture_score: number | null;
  risk_classification: string | null;
  anomaly_status: string | null;
  created_at: string;
  expires_at: string | null;
  capture_started_at: string | null;
  capture_ended_at: string | null;
  session_count: number;
  finding_count: number;
  latest_job: AnalysisJob | null;
}

export interface UploadResponse {
  capture: CaptureSummary;
  job: AnalysisJob;
  duplicate_of: string | null;
}

export interface CountEntry {
  key: string;
  count: number;
}

export interface ScoringContribution {
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  sessions_affected: number;
  base_weight: number;
  confidence_multiplier: number;
  status_multiplier: number;
  repetition_multiplier: number;
  penalty: number;
}

export interface ScoringDetail {
  score: number;
  classification: string;
  model_version: string;
  total_penalty: number;
  penalty_capped: boolean;
  base_score: number;
  severity_counts: Record<string, number>;
  status_counts: Record<string, number>;
  contributions: ScoringContribution[];
  weights: Record<string, unknown>;
  limitations: string[];
}

export interface AnomalyDetail {
  status: string;
  detail: string;
  model: string;
  feature_schema_version: string;
  random_seed: number | null;
  contamination: number | null;
  sessions_analyzed: number;
  features_used: number;
  active_features: string[];
  threshold: number | null;
  anomalous_count: number;
  limitations: string[];
}

export interface Finding {
  id: string;
  capture_id: string;
  session_id: string | null;
  rule_id: string;
  rule_version: string | null;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  category: string | null;
  evidence: Record<string, unknown> | null;
  standards: string[] | null;
  remediation: string | null;
  packet_range: (number | null)[] | null;
}

export interface SessionSummary {
  id: string;
  stream_index: number;
  client_ip: string;
  client_port: number;
  server_ip: string;
  server_port: number;
  ip_version: number;
  protocol: string;
  protocol_confidence: number;
  protocol_evidence: string | null;
  encryption_state: string;
  starttls_state: string | null;
  cleartext_auth_observed: boolean;
  packet_count: number;
  bytes_client_to_server: number;
  bytes_server_to_client: number;
  retransmission_count: number;
  out_of_order_count: number;
  gap_count: number;
  termination: string | null;
  complete_handshake: boolean;
  started_at: string | null;
  duration_seconds: number | null;
  negotiated_version: string | null;
  negotiated_cipher_suite: string | null;
  certificate_visibility: string | null;
  finding_count: number;
  max_severity: Severity | null;
  anomaly_label: string | null;
  anomaly_score: number | null;
}

export interface CipherSuiteInfo {
  id: string;
  name: string;
  known: boolean;
  key_exchange: string;
  authentication: string;
  encryption: string;
  mac: string;
  forward_secrecy: string;
  aead: boolean;
  anonymous: boolean;
  export_grade: boolean;
  null_encryption: boolean;
  weak_cipher: boolean;
  weak_mac: boolean;
}

export interface TLSHandshake {
  client_hello_seen: boolean;
  server_hello_seen: boolean;
  handshake_complete: boolean;
  record_version: string | null;
  client_max_version: string | null;
  offered_versions: string[] | null;
  negotiated_version: string | null;
  version_source: string | null;
  offered_cipher_suites: CipherSuiteInfo[] | null;
  negotiated_cipher_suite: string | null;
  key_exchange: string | null;
  authentication: string | null;
  encryption_algorithm: string | null;
  mac_algorithm: string | null;
  forward_secrecy: string | null;
  supported_groups: string[] | null;
  negotiated_group: string | null;
  signature_algorithms: string[] | null;
  alpn_offered: string[] | null;
  alpn_selected: string | null;
  sni: string | null;
  session_reuse: string | null;
  renegotiation_info: boolean | null;
  compression_methods: string[] | null;
  certificate_visibility: string;
  alerts: { level: string; description: string; direction: string }[] | null;
  field_availability: Record<string, string> | null;
}

export interface Certificate {
  id: string;
  chain_position: number;
  subject: string | null;
  subject_common_name: string | null;
  issuer: string | null;
  serial_number: string | null;
  sha256_fingerprint: string | null;
  not_before: string | null;
  not_after: string | null;
  is_expired: boolean | null;
  is_not_yet_valid: boolean | null;
  days_until_expiry: number | null;
  validity_days: number | null;
  public_key_algorithm: string | null;
  public_key_size: number | null;
  public_key_curve: string | null;
  signature_algorithm: string | null;
  signature_hash: string | null;
  san_dns: string[] | null;
  san_ip: string[] | null;
  basic_constraints_ca: boolean | null;
  key_usage: string[] | null;
  extended_key_usage: string[] | null;
  self_signed: boolean | null;
  chain_status: string;
  chain_notes: string[] | null;
  hostname_match: string;
  expected_hostname: string | null;
  parse_status: string;
}

export interface TimelineEntry {
  order: number;
  timestamp: number;
  packet_index: number;
  direction: string;
  event: string;
  detail: string;
  encryption: string;
}

export interface AnomalyContribution {
  feature: string;
  value: number;
  capture_median: number;
  deviation_scaled: number;
  direction: string;
  explanation: string;
}

export interface SessionDetail {
  session: SessionSummary;
  handshake: TLSHandshake | null;
  certificates: Certificate[];
  findings: Finding[];
  timeline: TimelineEntry[];
  notes: string[];
  server_banner: string | null;
  capabilities: string[];
  auth_mechanisms: string[];
  feature: {
    schema_version: string;
    features: Record<string, number>;
    anomaly_score: number | null;
    anomaly_label: string | null;
    contributions: AnomalyContribution[] | null;
  } | null;
}

export interface Metrics {
  capture: CaptureSummary;
  posture_score: number | null;
  risk_classification: string | null;
  scoring: ScoringDetail | null;
  anomaly: AnomalyDetail | null;
  severity_distribution: CountEntry[];
  status_distribution: CountEntry[];
  protocol_distribution: CountEntry[];
  encryption_distribution: CountEntry[];
  tls_version_distribution: CountEntry[];
  cipher_distribution: CountEntry[];
  certificate_status_distribution: CountEntry[];
  top_findings: Finding[];
  limitations: string[];
  ruleset_version: string | null;
  feature_schema_version: string | null;
  tool_version: string | null;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
