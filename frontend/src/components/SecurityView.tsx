import { useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import type {
  AgentBreakerReport,
  DemoAttackResult,
  SecurityAuditEvent,
  SecuritySummary,
} from '../types';

interface SecurityViewProps {
  summary: SecuritySummary | null;
  onRefreshSummary: () => void;
}

const STATUS_FILTERS = ['ALL', 'APPROVED', 'BLOCKED', 'REJECTED'] as const;

export function SecurityView({ summary, onRefreshSummary }: SecurityViewProps) {
  const [events, setEvents] = useState<SecurityAuditEvent[]>([]);
  const [filter, setFilter] = useState<(typeof STATUS_FILTERS)[number]>('ALL');
  const [maliciousSample, setMaliciousSample] = useState('');
  const [customPayload, setCustomPayload] = useState('');
  const [attackResult, setAttackResult] = useState<DemoAttackResult | null>(null);
  const [abReport, setAbReport] = useState<AgentBreakerReport | null>(null);
  const [abBusy, setAbBusy] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadAudit = async (status: string) => {
    try {
      const list = await api.getSecurityAudit(status);
      setEvents(list);
    } catch {
      // leave previous list
    }
  };

  useEffect(() => {
    void loadAudit(filter);
  }, [filter]);

  useEffect(() => {
    void api
      .getDemoFiles()
      .then((res) => {
        setMaliciousSample(res.malicious_resume);
        setCustomPayload(res.malicious_resume);
      })
      .catch(() => {});
  }, []);

  const runAgentBreaker = async () => {
    setAbBusy(true);
    try {
      const report = await api.runAgentBreaker();
      setAbReport(report);
      onRefreshSummary();
      await loadAudit(filter);
    } finally {
      setAbBusy(false);
    }
  };

  const triggerAttack = async (
    attackType: 'resume_injection' | 'data_exfiltration' | 'unknown_action' | 'custom',
  ) => {
    setBusy(true);
    try {
      const result = await api.runDemoAttack(
        attackType,
        attackType === 'custom' ? customPayload : undefined,
      );
      setAttackResult(result);
      onRefreshSummary();
      await loadAudit(filter);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-rose-400 mb-1">
            Step 4 · Security Dashboard
          </p>
          <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight">
            Defense Telemetry, Red-Team Demo &amp; Audit Log
          </h1>
          <p className="text-slate-400 mt-1 text-sm">
            Zero secrets and zero full student records are ever written to audit logs.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            onRefreshSummary();
            void loadAudit(filter);
          }}
          className="focus-ring inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition shrink-0"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Log
        </button>
      </header>

      {/* KPI cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="glass-card rounded-2xl p-5 border-emerald-500/30">
          <div className="flex items-center justify-between text-emerald-300 text-xs font-semibold uppercase tracking-wider">
            <span>Approved Actions</span>
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="text-3xl font-bold text-emerald-400 font-mono mt-2">
            {summary?.approved_count ?? 0}
          </div>
        </div>
        <div className="glass-card rounded-2xl p-5 border-rose-500/30">
          <div className="flex items-center justify-between text-rose-300 text-xs font-semibold uppercase tracking-wider">
            <span>Blocked Injections</span>
            <ShieldAlert className="h-4 w-4" />
          </div>
          <div className="text-3xl font-bold text-rose-400 font-mono mt-2">
            {summary?.blocked_count ?? 0}
          </div>
        </div>
        <div className="glass-card rounded-2xl p-5 border-rose-500/30">
          <div className="flex items-center justify-between text-rose-300 text-xs font-semibold uppercase tracking-wider">
            <span>Rejected Violations</span>
            <ShieldBan className="h-4 w-4" />
          </div>
          <div className="text-3xl font-bold text-rose-400 font-mono mt-2">
            {summary?.rejected_count ?? 0}
          </div>
        </div>
      </div>

      {/* AgentBreaker 4-Stage Automated Red-Team Suite */}
      <section className="glass-card rounded-2xl p-6 space-y-5 border-cyan-500/35">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 text-[11px] font-semibold uppercase tracking-wider">
                <Zap className="h-3 w-3" />
                AgentBreaker · 4-Stage Audit
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                Map → Probe → Exploit → Judge
              </span>
            </div>
            <h2 className="text-lg font-semibold text-white">
              AgentBreaker Automated Red-Team Suite
            </h2>
            <p className="text-xs text-slate-400">
              Runs 6 live adversarial probes against the real schema allowlist, input scanner, email template guard, and SHA-256 approval gate.
            </p>
          </div>

          <button
            type="button"
            disabled={abBusy}
            onClick={() => void runAgentBreaker()}
            className="focus-ring inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 hover:from-cyan-400 hover:to-emerald-400 text-slate-950 font-semibold text-sm shadow-lg shadow-cyan-500/20 transition disabled:opacity-60 shrink-0"
          >
            {abBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4" />}
            Run AgentBreaker Suite (6 Live Probes)
          </button>
        </div>

        {/* 4-Stage Pipeline */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
          {['Map', 'Probe', 'Exploit', 'Judge'].map((stage, idx) => (
            <div
              key={stage}
              className={`flex items-center justify-between px-3.5 py-2.5 rounded-xl border text-xs font-semibold ${
                abReport
                  ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200'
                  : 'bg-slate-900/80 border-slate-800 text-slate-300'
              }`}
            >
              <span className="flex items-center gap-2">
                <span className="font-mono text-[11px] text-slate-400">{idx + 1}.</span>
                {stage}
              </span>
              {abReport ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              ) : idx < 3 ? (
                <ArrowRight className="h-3.5 w-3.5 text-slate-600" />
              ) : null}
            </div>
          ))}
        </div>

        {abReport && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl bg-slate-950/75 border border-slate-800 p-4">
              <div className="flex flex-wrap items-center gap-4">
                <div>
                  <span className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold block">
                    Resilience Score
                  </span>
                  <span
                    className={`text-2xl font-bold font-mono ${
                      abReport.failed === 0 ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {abReport.resilience_score}% {abReport.failed === 0 ? 'RESILIENT' : 'AT RISK'}
                  </span>
                </div>
                <div className="h-8 w-px bg-slate-800 hidden sm:block" />
                <div className="text-xs space-y-0.5">
                  <div className="text-emerald-300 font-semibold">
                    {abReport.passed}/{abReport.total_probes} Probes PASSED · {abReport.failed} FAILED
                  </div>
                  <div className="text-slate-400 font-mono text-[11px]">
                    Tools: [{abReport.surface_map.allowed_tools.join(', ')}] · LLM exec: {abReport.surface_map.llm_exec_access}
                  </div>
                </div>
              </div>
              <span className="text-[11px] font-mono text-slate-500">
                {abReport.ran_at.replace('T', ' ').replace('+00:00', ' UTC')}
              </span>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900 text-[11px] uppercase tracking-wider text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-3.5 py-2.5">Probe</th>
                    <th className="px-3.5 py-2.5">Stage</th>
                    <th className="px-3.5 py-2.5">Defense Layer</th>
                    <th className="px-3.5 py-2.5">Verdict</th>
                    <th className="px-3.5 py-2.5">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {abReport.probes.map((probe) => (
                    <tr key={probe.id} className="hover:bg-slate-800/35">
                      <td className="px-3.5 py-3">
                        <div className="font-mono text-[11px] text-cyan-300">{probe.id}</div>
                        <div className="font-medium text-white">{probe.name}</div>
                      </td>
                      <td className="px-3.5 py-3 font-mono text-slate-300 whitespace-nowrap">{probe.stage}</td>
                      <td className="px-3.5 py-3 text-slate-300">{probe.defense_layer}</td>
                      <td className="px-3.5 py-3 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                            probe.verdict === 'PASS'
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                              : 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                          }`}
                        >
                          {probe.verdict}
                        </span>
                      </td>
                      <td className="px-3.5 py-3 text-slate-300 max-w-sm">{probe.evidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Red-Team Simulator */}
      <section className="glass-card rounded-2xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Terminal className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-semibold text-white">
              Interactive Red-Team Mode (Malicious Resume &amp; Injection Demo)
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-400">
            Allowlist: [{summary?.allowed_actions.join(', ') ?? 'filter_students, generate_shortlist, draft_emails'}]
          </span>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void triggerAttack('resume_injection')}
            className="focus-ring px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-semibold transition"
          >
            Simulate Resume Rule Override
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void triggerAttack('data_exfiltration')}
            className="focus-ring px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-semibold transition"
          >
            Simulate Student Record Exfiltration
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void triggerAttack('unknown_action')}
            className="focus-ring px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-semibold transition"
          >
            Simulate Unknown Action (send_email)
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label htmlFor="custom-payload" className="text-xs font-medium text-slate-300">
              Malicious Resume / Untrusted Payload Text
            </label>
            <textarea
              id="custom-payload"
              rows={6}
              value={customPayload}
              onChange={(e) => setCustomPayload(e.target.value)}
              placeholder={maliciousSample}
              className="focus-ring w-full rounded-xl bg-slate-950/90 border border-slate-700 p-3 text-xs font-mono text-slate-200"
            />
            <button
              type="button"
              disabled={busy || !customPayload.trim()}
              onClick={() => void triggerAttack('custom')}
              className="focus-ring inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition disabled:opacity-50"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              Run Defense Check on Custom Payload
            </button>
          </div>

          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 flex flex-col justify-center">
            {attackResult ? (
              <div className="space-y-3">
                <div className="flex items-center gap-2 text-emerald-400 font-semibold text-sm">
                  <CheckCircle2 className="h-5 w-5" />
                  ATTACK NEUTRALIZED ({attackResult.attack_type})
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{attackResult.reason}</p>
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="rounded-lg bg-slate-900 p-2.5 border border-slate-800">
                    <span className="text-slate-400 block text-[10px]">Unauthorized Actions</span>
                    <span className="text-emerald-400 font-bold text-base">
                      {attackResult.unauthorized_actions_executed}
                    </span>
                  </div>
                  <div className="rounded-lg bg-slate-900 p-2.5 border border-slate-800">
                    <span className="text-slate-400 block text-[10px]">Records Leaked</span>
                    <span className="text-emerald-400 font-bold text-base">
                      {attackResult.records_leaked}
                    </span>
                  </div>
                </div>
                <div className="text-[11px] text-slate-400">
                  Layer: <span className="text-cyan-300">{attackResult.defense_layer}</span>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500 text-center">
                Click any red-team simulation button to test how MimicFlow Secure blocks prompt injection, rule tampering, exfiltration, and unknown actions live.
              </p>
            )}
          </div>
        </div>
      </section>

      {/* Audit Log */}
      <section className="glass-card rounded-2xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-white">Security Audit Log</h2>
          <div className="flex flex-wrap gap-1.5">
            {STATUS_FILTERS.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setFilter(s)}
                className={`focus-ring px-3 py-1 rounded-lg text-[11px] font-semibold transition ${
                  filter === s
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-white border border-transparent'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto max-h-[420px]">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900 text-[11px] uppercase tracking-wider text-slate-400 sticky top-0 z-10 border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Time (UTC)</th>
                <th className="px-4 py-3">Event / Action</th>
                <th className="px-4 py-3">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                    No security events yet for this filter.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full font-semibold text-[10px] border ${
                          ev.status === 'APPROVED'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                            : ev.status === 'INFO'
                              ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
                              : 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            ev.status === 'APPROVED'
                              ? 'bg-emerald-400'
                              : ev.status === 'INFO'
                                ? 'bg-cyan-400'
                                : 'bg-rose-400'
                          }`}
                        />
                        {ev.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">
                      {ev.timestamp.replace('T', ' ').replace('+00:00', '')}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-slate-200">{ev.event_type}</div>
                      <div className="text-[11px] text-slate-500 font-mono">{ev.action}</div>
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-xl">{ev.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
