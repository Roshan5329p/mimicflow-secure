import { useRef, useState, type DragEvent } from 'react';
import {
  AlertTriangle,
  Download,
  FileSpreadsheet,
  Loader2,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { api, apiUrl } from '../api';
import type { RunResult, WorkflowRecord } from '../types';

interface RunViewProps {
  workflow: WorkflowRecord | null;
  lastRun: RunResult | null;
  onRunCompleted: (result: RunResult) => void;
  onGoToReview: () => void;
  onRefreshSecurity: () => void;
}

export function RunView({
  workflow,
  lastRun,
  onRunCompleted,
  onGoToReview,
  onRefreshSecurity,
}: RunViewProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResultTab, setActiveResultTab] = useState<'shortlist' | 'emails' | 'rejected'>('shortlist');

  if (!workflow) {
    return (
      <div className="glass-card rounded-2xl p-10 text-center space-y-4">
        <FileSpreadsheet className="h-10 w-10 text-slate-500 mx-auto" />
        <h2 className="text-xl font-semibold text-white">No workflow selected</h2>
        <p className="text-sm text-slate-400">Load and approve a workflow before executing it on a CSV.</p>
      </div>
    );
  }

  const isApproved = workflow.status === 'approved';

  const runDemo = async (dataset: 'sample' | 'attack') => {
    setError(null);
    setLoading(true);
    try {
      const result = await api.runDemoDataset(workflow.id, dataset);
      onRunCompleted(result);
      onRefreshSecurity();
      setActiveResultTab('shortlist');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Execution failed.');
      onRefreshSecurity();
    } finally {
      setLoading(false);
    }
  };

  const runUpload = async (file: File) => {
    setError(null);
    setLoading(true);
    try {
      const result = await api.runCsvUpload(workflow.id, file);
      onRunCompleted(result);
      onRefreshSecurity();
      setActiveResultTab('shortlist');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV upload failed.');
      onRefreshSecurity();
    } finally {
      setLoading(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void runUpload(file);
  };

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400 mb-1">
          Step 3 · Execute Safely
        </p>
        <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight">
          Run Approved Workflow on Student CSV
        </h1>
        <p className="text-slate-400 mt-1 text-sm">
          Executes only predefined Python functions against your approved rules. Emails are generated strictly as{' '}
          <span className="text-emerald-300 font-medium">DRAFT ONLY</span> and never sent automatically.
        </p>
      </header>

      {/* Approval gate warning */}
      {!isApproved && (
        <div className="rounded-2xl bg-amber-500/10 border border-amber-500/40 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <Lock className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-amber-200">Execution Blocked — Approval Required</h2>
              <p className="text-xs text-amber-100/80 mt-0.5">
                This workflow is in draft state. Backend security checks enforce explicit approval of the exact plan hash before running.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onGoToReview}
            className="focus-ring px-4 py-2 rounded-xl bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs shrink-0 transition"
          >
            Go to Review &amp; Approve
          </button>
        </div>
      )}

      {/* Upload + One-click demo buttons */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div
          role="button"
          tabIndex={0}
          aria-label="Upload student CSV file"
          onClick={() => inputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`focus-ring xl:col-span-2 glass-card rounded-2xl p-6 text-center cursor-pointer border-dashed transition ${
            dragging ? 'border-cyan-400 bg-cyan-500/10' : 'border-slate-700 hover:border-cyan-500/50'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void runUpload(file);
              e.target.value = '';
            }}
          />
          {loading ? (
            <Loader2 className="h-8 w-8 text-cyan-400 animate-spin mx-auto mb-2" />
          ) : (
            <UploadCloud className="h-8 w-8 text-cyan-400 mx-auto mb-2" />
          )}
          <p className="text-sm font-semibold text-white">Drop a student CSV file here, or click to browse</p>
          <p className="text-xs text-slate-400 mt-1">
            Required columns: <code className="text-slate-300">student_id, name, email, branch, cgpa, backlogs</code>
          </p>
        </div>

        <div className="glass-card rounded-2xl p-5 flex flex-col justify-center gap-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">
            Quick Live Demo Cohorts
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={() => void runDemo('sample')}
            className="focus-ring w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50"
          >
            <FileSpreadsheet className="h-4 w-4" />
            Run Sample 18 Students
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void runDemo('attack')}
            className="focus-ring w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 font-semibold text-sm transition disabled:opacity-50"
          >
            <ShieldAlert className="h-4 w-4" />
            Run Malicious Resume Cohort
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl bg-rose-500/10 border border-rose-500/40 p-4 text-sm text-rose-200 flex items-start gap-3"
        >
          <AlertTriangle className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Execution Blocked</p>
            <p className="text-rose-300/90 mt-0.5">{error}</p>
          </div>
        </div>
      )}

      {/* Results */}
      {lastRun && (
        <div className="space-y-5">
          {/* KPI strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="glass-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Total Processed</div>
              <div className="text-2xl font-bold text-white mt-1 font-mono">{lastRun.total_students}</div>
            </div>
            <div className="glass-card rounded-2xl p-4 border-emerald-500/25">
              <div className="text-xs text-emerald-300">Shortlisted</div>
              <div className="text-2xl font-bold text-emerald-400 mt-1 font-mono">{lastRun.shortlisted_count}</div>
            </div>
            <div className="glass-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Filtered Out</div>
              <div className="text-2xl font-bold text-slate-200 mt-1 font-mono">{lastRun.rejected_count}</div>
            </div>
            <div className="glass-card rounded-2xl p-4 border-rose-500/30">
              <div className="text-xs text-rose-300">Threats Blocked</div>
              <div className="text-2xl font-bold text-rose-400 mt-1 font-mono">{lastRun.threats_blocked}</div>
            </div>
          </div>

          {lastRun.threat_findings.length > 0 && (
            <div className="rounded-2xl bg-rose-500/10 border border-rose-500/35 p-4 space-y-2">
              <div className="flex items-center gap-2 text-rose-300 text-sm font-semibold">
                <ShieldAlert className="h-4 w-4" />
                Prompt Injection / Exfiltration Attempts Blocked ({lastRun.threat_findings.length})
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {lastRun.threat_findings.map((t, idx) => (
                  <div key={idx} className="rounded-xl bg-slate-950/70 border border-rose-500/25 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-mono font-semibold text-white">
                        {t.student_id} · {t.field}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold text-[10px]">
                        {t.action_taken}
                      </span>
                    </div>
                    <p className="text-rose-200/90 font-mono truncate">{t.snippet}</p>
                    <p className="text-slate-400 mt-1">Flags: {t.categories.join(', ')}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Downloads & result tabs */}
          <div className="glass-card rounded-2xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {(['shortlist', 'emails', 'rejected'] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setActiveResultTab(tab)}
                    className={`focus-ring px-3.5 py-1.5 rounded-lg text-xs font-semibold transition ${
                      activeResultTab === tab
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                        : 'text-slate-400 hover:text-white border border-transparent'
                    }`}
                  >
                    {tab === 'shortlist'
                      ? `Shortlist (${lastRun.shortlisted_count})`
                      : tab === 'emails'
                        ? `Email Drafts (${lastRun.email_drafts.length})`
                        : `Excluded (${lastRun.rejected_count})`}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <a
                  href={apiUrl(`/api/run/${lastRun.run_id}/download/shortlist`)}
                  download
                  className="focus-ring inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-xs font-semibold text-white transition"
                >
                  <Download className="h-3.5 w-3.5" />
                  Shortlist CSV
                </a>
                <a
                  href={apiUrl(`/api/run/${lastRun.run_id}/download/emails`)}
                  download
                  className="focus-ring inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-xs font-semibold text-emerald-200 transition"
                >
                  <Mail className="h-3.5 w-3.5" />
                  Email Drafts
                </a>
              </div>
            </div>

            {activeResultTab === 'shortlist' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">ID</th>
                      <th className="px-4 py-3">Student</th>
                      <th className="px-4 py-3">Branch</th>
                      <th className="px-4 py-3">CGPA</th>
                      <th className="px-4 py-3">Backlogs</th>
                      <th className="px-4 py-3">Verification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {lastRun.shortlisted.map((s) => (
                      <tr key={s.student_id} className="hover:bg-slate-800/40 transition">
                        <td className="px-4 py-3 font-mono text-xs text-cyan-300">{s.student_id}</td>
                        <td className="px-4 py-3">
                          <div className="font-medium text-white">{s.name}</div>
                          <div className="text-xs text-slate-400">{s.email}</div>
                        </td>
                        <td className="px-4 py-3">
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 font-mono text-xs">
                            {s.branch}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono font-semibold text-emerald-400">
                          {s.cgpa.toFixed(2)}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-300">{s.backlogs}</td>
                        <td className="px-4 py-3 text-xs text-slate-400">
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            Rule verified
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {activeResultTab === 'emails' && (
              <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
                {lastRun.email_drafts.map((draft) => (
                  <div
                    key={draft.student_id}
                    className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-cyan-300">{draft.to_email}</span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
                        DRAFT ONLY · auto_send=false
                      </span>
                    </div>
                    <div className="text-sm font-semibold text-white">{draft.subject}</div>
                    <pre className="whitespace-pre-wrap font-sans text-xs text-slate-300 bg-slate-950/70 rounded-lg p-3 border border-slate-800/80 leading-relaxed">
                      {draft.body}
                    </pre>
                  </div>
                ))}
              </div>
            )}

            {activeResultTab === 'rejected' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-slate-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">ID</th>
                      <th className="px-4 py-3">Branch</th>
                      <th className="px-4 py-3">CGPA</th>
                      <th className="px-4 py-3">Backlogs</th>
                      <th className="px-4 py-3">Exclusion Reason(s)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {lastRun.rejected_summary.map((r) => (
                      <tr key={r.student_id} className="hover:bg-slate-800/40">
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">{r.student_id}</td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">{r.branch}</td>
                        <td className="px-4 py-3 font-mono text-slate-300">{r.cgpa.toFixed(2)}</td>
                        <td className="px-4 py-3 font-mono text-slate-300">{r.backlogs}</td>
                        <td className="px-4 py-3 text-xs text-rose-300">{r.reasons.join(' · ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
