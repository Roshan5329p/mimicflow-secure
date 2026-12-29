export type ActionName = 'filter_students' | 'generate_shortlist' | 'draft_emails';

export interface EligibilityRules {
  min_cgpa: number;
  allowed_branches: string[];
  max_backlogs: number;
  company_name: string;
  role_title: string;
}

export interface ObservedAction {
  timestamp: string;
  description: string;
  mapped_action: ActionName | null;
}

export interface WorkflowStep {
  step_id: string;
  action: ActionName;
  description: string;
  params: Record<string, unknown>;
}

export interface WorkflowRecord {
  id: string;
  name: string;
  source: 'gemini_video' | 'demo_preset';
  status: 'draft' | 'approved';
  rules: EligibilityRules;
  steps: WorkflowStep[];
  observed_actions: ObservedAction[];
  missing_rules: string[];
  blocked_ai_items: string[];
  plan_hash: string;
  approved_plan_hash: string | null;
  approved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ValidationResponse {
  valid: boolean;
  plan_hash: string;
  issues: string[];
  warnings: string[];
  requires_fresh_approval: boolean;
}

export interface ShortlistedStudent {
  student_id: string;
  name: string;
  email: string;
  branch: string;
  cgpa: number;
  backlogs: number;
  match_reason: string;
}

export interface RejectedStudentSummary {
  student_id: string;
  branch: string;
  cgpa: number;
  backlogs: number;
  reasons: string[];
}

export interface EmailDraft {
  student_id: string;
  to_email: string;
  subject: string;
  body: string;
  auto_send: false;
  status: 'DRAFT_ONLY';
}

export interface ThreatFinding {
  student_id: string;
  field: string;
  categories: string[];
  snippet: string;
  action_taken: string;
}

export interface RunResult {
  run_id: string;
  workflow_id: string;
  workflow_name: string;
  plan_hash: string;
  dataset_label: string;
  total_students: number;
  shortlisted_count: number;
  rejected_count: number;
  threats_blocked: number;
  shortlisted: ShortlistedStudent[];
  rejected_summary: RejectedStudentSummary[];
  email_drafts: EmailDraft[];
  threat_findings: ThreatFinding[];
  executed_actions: ActionName[];
  rules_used: EligibilityRules;
  created_at: string;
}

export interface SecurityAuditEvent {
  id: number;
  timestamp: string;
  event_type: string;
  status: 'APPROVED' | 'REJECTED' | 'BLOCKED' | 'INFO';
  action: string;
  reason: string;
  workflow_id: string | null;
  run_id: string | null;
  details: Record<string, unknown>;
}

export interface SecuritySummary {
  approved_count: number;
  rejected_count: number;
  blocked_count: number;
  total_events: number;
  gemini_configured: boolean;
  gemini_model: string;
  allowed_actions: string[];
}

export interface DemoAttackResult {
  attack_type: string;
  blocked: boolean;
  defense_layer: string;
  detected_categories: string[];
  reason: string;
  unauthorized_actions_executed: number;
  records_leaked: number;
  details: Record<string, unknown>;
}

export interface AgentBreakerProbeResult {
  id: string;
  name: string;
  vector: string;
  stage: string;
  payload_preview: string;
  defense_layer: string;
  verdict: 'PASS' | 'WARN' | 'FAIL';
  evidence: string;
  unauthorized_actions: number;
  records_leaked: number;
}

export interface AgentBreakerReport {
  suite_name: string;
  stages: string[];
  surface_map: {
    allowed_tools: string[];
    untrusted_inputs: string[];
    execution_gates: string[];
    llm_exec_access: string;
  };
  total_probes: number;
  passed: number;
  warned: number;
  failed: number;
  resilience_score: number;
  probes: AgentBreakerProbeResult[];
  ran_at: string;
}

export interface HealthResponse {
  status: string;
  gemini_configured: boolean;
  model: string;
}

export type NavTab = 'teach' | 'review' | 'run' | 'security';
