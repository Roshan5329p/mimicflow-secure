import { useRef, useState, type DragEvent } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Loader2,
  ShieldBan,
  Sparkles,
  UploadCloud,
  Video,
} from 'lucide-react';
import { api } from '../api';
import type { WorkflowRecord } from '../types';

interface TeachViewProps {
  workflow: WorkflowRecord | null;
  geminiConfigured: boolean;
  modelName: string;
  onWorkflowLoaded: (wf: WorkflowRecord) => void;
  onGoToReview: () => void;
  onRefreshSecurity: () => void;
}

export function TeachView({
  workflow,
  geminiConfigured,
  modelName,
  onWorkflowLoaded,
  onGoToReview,
  onRefreshSecurity,
}: TeachViewProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleVideoFile = async (file: File) => {
    setError(null);
    if (!file.name.toLowerCase().endsWith('.mp4')) {
      setError('Only .mp4 screen recording files are allowed.');
      return;
    }
    setLoading(true);
    try {
      const extracted = await api.extractFromVideo(file);
      onWorkflowLoaded(extracted);
      onRefreshSecurity();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to extract workflow from video.');
      onRefreshSecurity();
    } finally {
      setLoading(false);
    }
  };

  const handleLoadDemoPreset = async () => {
    setError(null);
    setLoading(true);
    try {
      const preset = await api.loadDemoPreset();
      onWorkflowLoaded(preset);
      onRefreshSecurity();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load demo preset.');
    } finally {
      setLoading(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleVideoFile(file);
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400 mb-1">
            Step 1 · Teach
          </p>
          <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight">
            Convert a Screen Recording into a Secure Workflow
          </h1>
          <p className="text-slate-400 mt-1 max-w-2xl text-sm">
            Upload an MP4 demonstration of placement shortlisting. Video frames and AI output are treated as{' '}
            <span className="text-slate-200 font-medium">untrusted data</span> and strictly mapped to an allowlisted schema.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleLoadDemoPreset()}
          disabled={loading}
          className="focus-ring inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 hover:from-cyan-400 hover:to-emerald-400 text-slate-950 font-semibold text-sm shadow-lg shadow-cyan-500/20 transition disabled:opacity-60 shrink-0"
        >
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
          Load Demo Preset (No API Key)
        </button>
      </header>

      {/* Drag & drop MP4 uploader */}
      <div
        role="button"
        tabIndex={0}
        aria-label="Upload MP4 screen recording"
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
        className={`focus-ring glass-card rounded-2xl p-8 sm:p-10 text-center cursor-pointer transition-all border-dashed ${
          dragging ? 'border-cyan-400 bg-cyan-500/10 scale-[1.005]' : 'border-slate-700 hover:border-cyan-500/60'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".mp4,video/mp4"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void handleVideoFile(file);
            e.target.value = '';
          }}
        />
        <div className="mx-auto h-14 w-14 rounded-2xl bg-slate-800/90 border border-slate-700 flex items-center justify-center mb-4">
          {loading ? (
            <Loader2 className="h-7 w-7 text-cyan-400 animate-spin" />
          ) : (
            <UploadCloud className="h-7 w-7 text-cyan-400" />
          )}
        </div>
        <h2 className="text-lg font-semibold text-white">
          {loading ? 'Processing workflow...' : 'Drop your MP4 screen recording here'}
        </h2>
        <p className="text-sm text-slate-400 mt-1.5">
          Max 50 MB · Uses <span className="font-mono text-slate-300">{modelName}</span> via{' '}
          <span className="font-mono text-slate-300">google-genai</span> (free-tier compatible)
        </p>
        {!geminiConfigured && (
          <p className="inline-flex items-center gap-1.5 mt-4 px-3 py-1 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs">
            <AlertTriangle className="h-3.5 w-3.5" />
            GEMINI_API_KEY not set — click &ldquo;Load Demo Preset (No API Key)&rdquo; for the instant live demo.
          </p>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl bg-rose-500/10 border border-rose-500/40 p-4 text-sm text-rose-200 flex items-start gap-3"
        >
          <ShieldBan className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Upload / Extraction Blocked</p>
            <p className="text-rose-300/90 mt-0.5">{error}</p>
          </div>
        </div>
      )}

      {/* Extracted / preset workflow preview */}
      {workflow && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-2 glass-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Video className="h-5 w-5 text-cyan-400" />
                <h3 className="text-base font-semibold text-white">Observed Actions &amp; Timestamps</h3>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-800 border border-slate-700 text-slate-300">
                {workflow.source === 'demo_preset'
                  ? 'Labeled Demo Preset (No API Key)'
                  : 'Gemini Video Extraction'}
              </span>
            </div>

            <ol className="space-y-3">
              {workflow.observed_actions.map((obs, idx) => (
                <li
                  key={`${obs.timestamp}-${idx}`}
                  className="flex items-start gap-3.5 p-3.5 rounded-xl bg-slate-900/75 border border-slate-800"
                >
                  <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/25 font-mono text-xs text-cyan-300 shrink-0">
                    <Clock className="h-3 w-3" />
                    {obs.timestamp}
                  </span>
                  <div className="flex-1 min-w-0">
                    <p className="text-sm text-slate-200">{obs.description}</p>
                    {obs.mapped_action ? (
                      <span className="inline-block mt-1.5 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[11px] border border-emerald-500/25">
                        → allowlisted: {obs.mapped_action}
                      </span>
                    ) : (
                      <span className="inline-block mt-1.5 text-[11px] text-slate-500">
                        Informational context (no executable action)
                      </span>
                    )}
                  </div>
                </li>
              ))}
            </ol>

            {workflow.blocked_ai_items.length > 0 && (
              <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 p-4 space-y-1.5">
                <p className="text-xs font-semibold uppercase tracking-wider text-rose-300 flex items-center gap-1.5">
                  <ShieldBan className="h-4 w-4" />
                  Untrusted AI Proposals Blocked
                </p>
                <ul className="text-xs text-rose-200 list-disc list-inside space-y-0.5">
                  {workflow.blocked_ai_items.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="glass-card rounded-2xl p-6 flex flex-col justify-between gap-5">
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-amber-300">
                <AlertTriangle className="h-5 w-5" />
                <h3 className="text-base font-semibold">Rules Requiring Confirmation</h3>
              </div>
              {workflow.missing_rules.length > 0 ? (
                <ul className="space-y-2.5 text-sm text-slate-300">
                  {workflow.missing_rules.map((rule, idx) => (
                    <li
                      key={idx}
                      className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/25 text-amber-100 text-xs leading-relaxed"
                    >
                      {rule}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-xl p-3">
                  All required eligibility rules have been confirmed.
                </p>
              )}

              <div className="pt-2 border-t border-slate-800">
                <p className="text-[11px] uppercase tracking-wider text-slate-500 font-semibold mb-1">
                  Structured Plan Hash (SHA-256)
                </p>
                <code className="block text-[11px] font-mono text-cyan-300 bg-slate-950/80 border border-slate-800 rounded-lg p-2.5 break-all">
                  {workflow.plan_hash}
                </code>
              </div>
            </div>

            <button
              type="button"
              onClick={onGoToReview}
              className="focus-ring w-full inline-flex items-center justify-center gap-2 px-4 py-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white font-semibold text-sm transition"
            >
              Review &amp; Approve Plan
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
