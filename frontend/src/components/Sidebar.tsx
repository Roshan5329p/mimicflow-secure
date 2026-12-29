import {
  CheckCircle2,
  ClipboardCheck,
  Play,
  ShieldAlert,
  ShieldCheck,
  Video,
} from 'lucide-react';
import type { NavTab, SecuritySummary, WorkflowRecord } from '../types';

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  workflow: WorkflowRecord | null;
  summary: SecuritySummary | null;
  geminiConfigured: boolean;
  modelName: string;
}

const NAV_ITEMS: { id: NavTab; label: string; subtitle: string; icon: typeof Video }[] = [
  { id: 'teach', label: 'Teach', subtitle: 'Video extraction', icon: Video },
  { id: 'review', label: 'Review', subtitle: 'Rules & approval', icon: ClipboardCheck },
  { id: 'run', label: 'Run', subtitle: 'Execute on CSV', icon: Play },
  { id: 'security', label: 'Security', subtitle: 'Audit & red-team', icon: ShieldAlert },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  workflow,
  summary,
  geminiConfigured,
  modelName,
}: SidebarProps) {
  const threatTotal = (summary?.blocked_count ?? 0) + (summary?.rejected_count ?? 0);

  return (
    <aside className="w-full lg:w-72 shrink-0 border-b lg:border-b-0 lg:border-r border-slate-800/80 bg-[#090f1d]/95 flex flex-col">
      {/* Brand */}
      <div className="p-5 border-b border-slate-800/70">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-400 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="h-5 w-5 text-slate-950" strokeWidth={2.5} />
          </div>
          <div>
            <div className="font-semibold tracking-tight text-white text-lg leading-tight">
              MimicFlow <span className="text-cyan-400">Secure</span>
            </div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
              BUILD&amp;BREAK · IIT Roorkee
            </div>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav aria-label="Main navigation" className="p-3 grid grid-cols-2 lg:grid-cols-1 content-start gap-1.5 flex-1">
        {NAV_ITEMS.map((item, idx) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              aria-current={active ? 'page' : undefined}
              className={`focus-ring group flex items-center gap-3 px-3.5 py-3 rounded-xl text-left transition-all ${
                active
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 shadow-sm shadow-cyan-500/10'
                  : 'text-slate-300 hover:bg-slate-800/60 border border-transparent hover:text-white'
              }`}
            >
              <span
                className={`h-8 w-8 rounded-lg flex items-center justify-center shrink-0 transition-colors ${
                  active
                    ? 'bg-cyan-400/20 text-cyan-300'
                    : 'bg-slate-800/80 text-slate-400 group-hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4" />
              </span>
              <span className="flex-1 min-w-0">
                <span className="flex items-center gap-2 text-sm font-semibold">
                  <span className="text-[11px] font-mono text-slate-500">{idx + 1}.</span>
                  {item.label}
                </span>
                <span className="block text-[11px] text-slate-400 truncate">{item.subtitle}</span>
              </span>
              {item.id === 'security' && threatTotal > 0 && (
                <span className="px-2 py-0.5 text-[11px] font-semibold rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">
                  {threatTotal}
                </span>
              )}
              {item.id === 'review' && workflow?.status === 'approved' && (
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              )}
            </button>
          );
        })}
      </nav>

      {/* Active workflow & runtime status */}
      <div className="p-4 border-t border-slate-800/70 space-y-3 text-xs">
        <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold mb-1.5">
            Active Workflow
          </div>
          {workflow ? (
            <div className="space-y-1.5">
              <div className="text-slate-200 font-medium truncate" title={workflow.name}>
                {workflow.name}
              </div>
              <div className="flex items-center justify-between gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                    workflow.status === 'approved'
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      workflow.status === 'approved' ? 'bg-emerald-400' : 'bg-amber-400'
                    }`}
                  />
                  {workflow.status === 'approved' ? 'Approved' : 'Draft — Review Required'}
                </span>
              </div>
            </div>
          ) : (
            <p className="text-slate-400">No workflow loaded yet. Start in Teach.</p>
          )}
        </div>

        <div className="flex items-center justify-between px-1 text-[11px]">
          <span className="text-slate-400 font-mono truncate">{modelName}</span>
          <span
            className={`px-2 py-0.5 rounded-full font-medium shrink-0 ${
              geminiConfigured
                ? 'bg-emerald-500/15 text-emerald-300'
                : 'bg-slate-800 text-slate-400'
            }`}
          >
            {geminiConfigured ? 'API Live' : 'Demo Mode'}
          </span>
        </div>
      </div>
    </aside>
  );
}
