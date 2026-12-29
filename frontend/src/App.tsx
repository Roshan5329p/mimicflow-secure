import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { ReviewView } from './components/ReviewView';
import { RunView } from './components/RunView';
import { SecurityView } from './components/SecurityView';
import { Sidebar } from './components/Sidebar';
import { TeachView } from './components/TeachView';
import type { NavTab, RunResult, SecuritySummary, WorkflowRecord } from './types';

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('teach');
  const [workflow, setWorkflow] = useState<WorkflowRecord | null>(null);
  const [lastRun, setLastRun] = useState<RunResult | null>(null);
  const [summary, setSummary] = useState<SecuritySummary | null>(null);
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [modelName, setModelName] = useState('gemini-3.5-flash-lite');

  const refreshSecurity = useCallback(() => {
    void api
      .getSecuritySummary()
      .then((s) => {
        setSummary(s);
        setGeminiConfigured(s.gemini_configured);
        setModelName(s.gemini_model);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    refreshSecurity();
    void api
      .health()
      .then((h) => {
        setGeminiConfigured(h.gemini_configured);
        setModelName(h.model);
      })
      .catch(() => {});
    void api
      .listWorkflows()
      .then((list) => {
        if (list.length > 0) setWorkflow(list[0]);
      })
      .catch(() => {});
  }, [refreshSecurity]);

  return (
    <div className="min-h-screen bg-[#070b14] bg-grid-pattern text-slate-100 flex flex-col lg:flex-row">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        workflow={workflow}
        summary={summary}
        geminiConfigured={geminiConfigured}
        modelName={modelName}
      />

      <main className="flex-1 min-w-0 p-5 sm:p-8 lg:p-10 max-w-6xl w-full mx-auto">
        {activeTab === 'teach' && (
          <TeachView
            workflow={workflow}
            geminiConfigured={geminiConfigured}
            modelName={modelName}
            onWorkflowLoaded={(wf) => {
              setWorkflow(wf);
              setLastRun(null);
            }}
            onGoToReview={() => setActiveTab('review')}
            onRefreshSecurity={refreshSecurity}
          />
        )}

        {activeTab === 'review' && (
          <ReviewView
            workflow={workflow}
            onWorkflowUpdated={(wf) => setWorkflow(wf)}
            onGoToTeach={() => setActiveTab('teach')}
            onGoToRun={() => setActiveTab('run')}
            onRefreshSecurity={refreshSecurity}
          />
        )}

        {activeTab === 'run' && (
          <RunView
            workflow={workflow}
            lastRun={lastRun}
            onRunCompleted={(result) => setLastRun(result)}
            onGoToReview={() => setActiveTab('review')}
            onRefreshSecurity={refreshSecurity}
          />
        )}

        {activeTab === 'security' && (
          <SecurityView summary={summary} onRefreshSummary={refreshSecurity} />
        )}
      </main>
    </div>
  );
}
