import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { api } from '../api';
import type { DemoAttackResult, SecurityAuditEvent, SecuritySummary } from '../types';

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
