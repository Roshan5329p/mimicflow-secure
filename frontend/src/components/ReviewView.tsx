import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Fingerprint,
  Lock,
  Save,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api';
import type { EligibilityRules, ValidationResponse, WorkflowRecord } from '../types';

interface ReviewViewProps {
  workflow: WorkflowRecord | null;
  onWorkflowUpdated: (wf: WorkflowRecord) => void;
  onGoToTeach: () => void;
  onGoToRun: () => void;
  onRefreshSecurity: () => void;
}

const KNOWN_BRANCHES = ['CSE', 'ECE', 'DSAI', 'EE', 'ME', 'CE'];

export function ReviewView({
  workflow,
  onWorkflowUpdated,
  onGoToTeach,
  onGoToRun,
  onRefreshSecurity,
}: ReviewViewProps) {
  const [rules, setRules] = useState<EligibilityRules | null>(workflow ? workflow.rules : null);
  const [validation, setValidation] = useState<ValidationResponse | null>(null);
  const [message, setMessage] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (workflow) {
      setRules({ ...workflow.rules, allowed_branches: [...workflow.rules.allowed_branches] });
    } else {
      setRules(null);
    }
    setValidation(null);
  }, [workflow?.id, workflow?.plan_hash]);

  if (!workflow || !rules) {
    return (
      <div className="glass-card rounded-2xl p-10 text-center space-y-4">
        <Lock className="h-10 w-10 text-slate-500 mx-auto" />
        <h2 className="text-xl font-semibold text-white">No workflow loaded to review</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Start in Teach to extract a workflow from an MP4 screen recording or load the labeled demo preset.
        </p>
        <button
          type="button"
          onClick={onGoToTeach}
          className="focus-ring px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition"
        >
          Go to Teach
        </button>
      </div>
    );
  }

  const hasUnsavedChanges = JSON.stringify(rules) !== JSON.stringify(workflow.rules);

  const toggleBranch = (branch: string) => {
    setRules((prev) => {
      if (!prev) return prev;
      const exists = prev.allowed_branches.includes(branch);
      const next = exists
        ? prev.allowed_branches.filter((b) => b !== branch)
        : [...prev.allowed_branches, branch];
      return { ...prev, allowed_branches: next };
    });
  };

  const handleSave = async () => {
    if (!rules.allowed_branches.length) {
      setMessage({ kind: 'err', text: 'Select at least one allowed branch.' });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const updated = await api.updateWorkflow(workflow.id, {
        name: workflow.name,
        rules,
        steps: workflow.steps,
        missing_rules: [],
      });
      const wasApproved = workflow.status === 'approved';
      onWorkflowUpdated(updated);
      onRefreshSecurity();
      setMessage({
        kind: wasApproved && updated.status === 'draft' ? 'warn' : 'ok',
        text:
          wasApproved && updated.status === 'draft'
            ? 'Plan modified! Previous approval was automatically revoked — fresh explicit approval is required before running.'
            : 'Plan saved and validated against strict Pydantic schema.',
      });
    } catch (err) {
      setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to save plan.' });
      onRefreshSecurity();
    } finally {
      setBusy(false);
    }
  };

  const handleValidate = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const res = await api.validateWorkflow(workflow.id);
      setValidation(res);
      onRefreshSecurity();
      setMessage({
        kind: res.valid ? 'ok' : 'err',
        text: res.valid
          ? 'Schema check passed: all actions belong to the strict Python allowlist.'
          : res.issues.join('; '),
      });
    } catch (err) {
      setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Validation failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async () => {
    if (hasUnsavedChanges) {
      setMessage({ kind: 'warn', text: 'Save your rule changes first before approving the exact plan hash.' });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const approved = await api.approveWorkflow(workflow.id);
      onWorkflowUpdated(approved);
      onRefreshSecurity();
      setMessage({
        kind: 'ok',
        text: `Approved exact plan hash ${approved.approved_plan_hash?.slice(0, 12)}…. Ready to execute on student CSV.`,
      });
    } catch (err) {
      setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Approval failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleTestUnknownAction = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await api.attemptUnauthorizedAction(workflow.id, workflow);
      setMessage({ kind: 'err', text: 'Unexpected: unauthorized action was not rejected!' });
    } catch (err) {
      onRefreshSecurity();
      setMessage({
        kind: 'ok',
        text: `Security Guard Verified — rejected unauthorized action: ${err instanceof Error ? err.message : 'HTTP 422'}`,
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400 mb-1">
            Step 2 · Review &amp; Approve
          </p>
          <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight">
            Approve Exact Eligibility Rules &amp; Workflow Steps
          </h1>
          <p className="text-slate-400 mt-1 text-sm">
            Any edit changes the SHA-256 plan fingerprint and revokes prior approval until you explicitly re-approve.
          </p>
        </div>

        <span
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold border shrink-0 ${
            workflow.status === 'approved'
              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
              : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
          }`}
        >
          {workflow.status === 'approved' ? (
            <>
              <ShieldCheck className="h-4 w-4" />
              APPROVED FOR EXECUTION
            </>
          ) : (
            <>
              <AlertTriangle className="h-4 w-4" />
              DRAFT — APPROVAL REQUIRED
            </>
          )}
        </span>
      </header>

      {message && (
        <div
          role="status"
          className={`rounded-xl p-4 text-sm border flex items-start gap-3 ${
            message.kind === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200'
              : message.kind === 'warn'
                ? 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                : 'bg-rose-500/10 border-rose-500/35 text-rose-200'
          }`}
        >
          {message.kind === 'ok' ? (
            <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0 mt-0.5" />
          ) : message.kind === 'warn' ? (
            <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <ShieldBan className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
          )}
          <span>{message.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        {/* Editable eligibility rules */}
        <section className="xl:col-span-2 glass-card rounded-2xl p-6 space-y-5">
          <h2 className="text-base font-semibold text-white">Eligibility Rules (User-Controlled)</h2>

          <div className="grid grid-cols-2 gap-4">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-300">Min CGPA (0–10)</span>
              <input
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={rules.min_cgpa}
                onChange={(e) => setRules({ ...rules, min_cgpa: Number(e.target.value) })}
                className="focus-ring w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm text-white font-mono"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-300">Max Backlogs</span>
              <input
                type="number"
                step="1"
                min="0"
                max="50"
                value={rules.max_backlogs}
                onChange={(e) => setRules({ ...rules, max_backlogs: Number(e.target.value) })}
                className="focus-ring w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm text-white font-mono"
              />
            </label>
          </div>

          <div className="space-y-2">
            <span className="text-xs font-medium text-slate-300">Allowed Branches</span>
            <div className="flex flex-wrap gap-2">
              {KNOWN_BRANCHES.map((branch) => {
                const selected = rules.allowed_branches.includes(branch);
                return (
                  <button
                    key={branch}
                    type="button"
                    onClick={() => toggleBranch(branch)}
                    aria-pressed={selected}
                    className={`focus-ring px-3 py-1.5 rounded-lg text-xs font-semibold font-mono border transition ${
                      selected
                        ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/50'
                        : 'bg-slate-900 text-slate-400 border-slate-700 hover:text-slate-200'
                    }`}
                  >
                    {branch}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-300">Company Name</span>
            <input
              type="text"
              value={rules.company_name}
              onChange={(e) => setRules({ ...rules, company_name: e.target.value })}
              className="focus-ring w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm text-white"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-300">Role Title</span>
            <input
              type="text"
              value={rules.role_title}
              onChange={(e) => setRules({ ...rules, role_title: e.target.value })}
              className="focus-ring w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm text-white"
            />
          </label>

          <button
            type="button"
            onClick={() => void handleSave()}
            disabled={busy}
            className="focus-ring w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white font-semibold text-sm transition disabled:opacity-60"
          >
            <Save className="h-4 w-4" />
            {hasUnsavedChanges ? 'Save Changed Rules (Invalidates Approval)' : 'Save Rules'}
          </button>
        </section>

        {/* Workflow step cards & approval controls */}
        <section className="xl:col-span-3 flex flex-col gap-5">
          <div className="glass-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-base font-semibold text-white">Allowlisted Workflow Steps</h2>
              <button
                type="button"
                onClick={() => void handleTestUnknownAction()}
                disabled={busy}
                className="focus-ring text-xs px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 font-medium transition"
              >
                Test Reject Unknown Action
              </button>
            </div>

            <div className="space-y-3">
              {workflow.steps.map((step, index) => (
                <div
                  key={step.step_id}
                  className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 hover:border-slate-700 transition"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2.5">
                      <span className="h-6 w-6 rounded-md bg-cyan-500/15 text-cyan-300 font-mono text-xs font-semibold flex items-center justify-center">
                        {index + 1}
                      </span>
                      <code className="text-sm font-mono font-semibold text-emerald-300">
                        {step.action}
                      </code>
                    </div>
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                      Allowlisted Python Function
                    </span>
                  </div>
                  <p className="text-sm text-slate-300">{step.description}</p>
                  <div className="mt-2.5 font-mono text-[11px] text-slate-400 bg-slate-950/70 rounded-lg px-3 py-2 border border-slate-800/80">
                    params: {JSON.stringify(step.params)}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="glass-card rounded-2xl p-6 space-y-4">
            <div className="flex items-start gap-3">
              <Fingerprint className="h-5 w-5 text-cyan-400 shrink-0 mt-0.5" />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Exact Plan Fingerprint (SHA-256)
                </div>
                <code className="block text-xs font-mono text-cyan-300 mt-1 break-all">
                  {workflow.plan_hash}
                </code>
                {validation && (
                  <p className="text-xs text-slate-400 mt-1.5">
                    Validation status:{' '}
                    <span className={validation.valid ? 'text-emerald-300' : 'text-rose-300'}>
                      {validation.valid ? 'VALID' : 'INVALID'}
                    </span>
                    {validation.warnings.length > 0 && ` · ${validation.warnings.length} note(s)`}
                  </p>
                )}
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => void handleValidate()}
                disabled={busy}
                className="focus-ring px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 font-semibold text-sm transition disabled:opacity-60"
              >
                Validate Plan
              </button>
              <button
                type="button"
                onClick={() => void handleApprove()}
                disabled={busy || workflow.status === 'approved'}
                className="focus-ring inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-semibold text-sm shadow-lg shadow-emerald-500/20 transition disabled:opacity-50"
              >
                <ShieldCheck className="h-4 w-4" />
                {workflow.status === 'approved' ? 'Exact Plan Approved' : 'Approve Exact Plan'}
              </button>
              {workflow.status === 'approved' && (
                <button
                  type="button"
                  onClick={onGoToRun}
                  className="focus-ring inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 font-semibold text-sm transition ml-auto"
                >
                  Continue to Run
                  <ArrowRight className="h-4 w-4" />
                </button>
              )}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
