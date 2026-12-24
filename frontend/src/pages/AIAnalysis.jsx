import React, { useEffect, useState } from 'react';
import { BrainCircuit, Link2, RefreshCw } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { ErrorBanner, NoticeBanner, StatusBadge } from '../components/UI';

export default function AIAnalysis() {
  const { demoMode } = useAuth();
  const [modelStatus, setModelStatus] = useState(null);
  const [correlations, setCorrelations] = useState([]);
  const [sameAppOnly, setSameAppOnly] = useState(true);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const load = async () => {
    if (demoMode) return;
    try {
      const [ms, corr] = await Promise.all([
        api.get('/ml/status'),
        api.get('/correlations'),
      ]);
      setModelStatus(ms.data);
      setCorrelations(corr.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode]);

  const runCorrelation = async () => {
    setError('');
    setInfo('');
    try {
      const res = await api.post(`/correlations/run?same_app_only=${sameAppOnly}`);
      setInfo(
        `Correlation complete (${sameAppOnly ? 'same-app scoped' : 'unscoped'}): ${res.data.created} new link(s), ${res.data.skipped_cross_app || 0} cross-app skipped.`
      );
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const runML = async () => {
    setError('');
    setInfo('');
    try {
      const res = await api.post('/ml/predict-all');
      setInfo(`ML triage updated ${res.data.scored} finding(s) using ${res.data.mode}.`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const reviewPair = async (id, verification_status) => {
    setError('');
    try {
      await api.patch(`/correlations/${id}`, { verification_status });
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Evidence Correlation & AI Triage</h1>
          <p className="text-sm text-slate-400 mt-1">
            Connect related SAST/DAST alerts and inspect Random Forest + SHAP prioritization.
          </p>
        </div>
        {!demoMode && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 mr-1">
              <input
                type="checkbox"
                checked={sameAppOnly}
                onChange={(e) => setSameAppOnly(e.target.checked)}
                className="rounded border-slate-600"
              />
              Same-app only
            </label>
            <button onClick={runCorrelation} className="cyber-btn-secondary">
              <Link2 className="w-4 h-4" />
              Run Correlation
            </button>
            <button onClick={runML} className="cyber-btn-primary">
              <BrainCircuit className="w-4 h-4" />
              Run ML Scoring
            </button>
            <button onClick={load} className="cyber-btn-secondary">
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        )}
      </div>

      <NoticeBanner
        tone="cyan"
        title="Scientific Integrity Notice"
        message="Two scanners agreeing raises a correlation score, NOT automatic confirmation. Random Forest predictions and SHAP attributions are triage aids only — never proof of exploitability."
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      {info && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {info}
        </div>
      )}

      <div className="cyber-card p-5 space-y-2">
        <h2 className="text-sm font-semibold text-white">ML Model Status</h2>
        {demoMode ? (
          <p className="text-xs text-slate-400">Sign in to inspect the live trained Random Forest model status.</p>
        ) : modelStatus ? (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <p className="text-slate-400">Loaded Artifact</p>
              <p className="mt-1 font-semibold text-slate-100">
                {modelStatus.model_loaded ? 'Trained Random Forest Ready' : 'Not Trained Yet (Rule Baseline Fallback)'}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <p className="text-slate-400">SHAP Explainability</p>
              <p className="mt-1 font-semibold text-slate-100">
                {modelStatus.shap_available ? 'TreeExplainer Available' : 'Install shap package'}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <p className="text-slate-400">Dataset Note</p>
              <p className="mt-1 text-slate-200">
                {modelStatus.metadata?.dataset_source || 'Train using ml/train_model.py on verified CSV'}
              </p>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-500">Loading model status...</p>
        )}
      </div>

      <div className="cyber-card p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Correlated SAST ↔ DAST Evidence Pairs</h2>
        {correlations.length === 0 ? (
          <p className="text-xs text-slate-500 py-4">
            No correlated pairs stored yet. Click &quot;Run Correlation&quot; after running both Semgrep and ZAP scans.
          </p>
        ) : (
          <div className="space-y-3">
            {correlations.map((c) => (
              <div
                key={c.id}
                className="p-4 rounded-lg bg-cyber-surface border border-cyber-border space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-cyan-400 uppercase">{c.category}</span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-violet-300">
                      Score: {(c.correlation_score * 100).toFixed(0)}%
                    </span>
                    <StatusBadge status={c.verification_status || 'unverified'} />
                  </div>
                </div>
                <p className="text-xs text-slate-300">{c.rationale}</p>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[11px] text-slate-500 font-mono">
                    SAST Finding #{c.sast_finding_id} ↔ DAST Finding #{c.dast_finding_id}
                  </p>
                  {!demoMode && (
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        onClick={() => reviewPair(c.id, 'manually_verified')}
                        className="px-2 py-1 rounded text-[11px] border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/10"
                      >
                        Verify
                      </button>
                      <button
                        onClick={() => reviewPair(c.id, 'rejected')}
                        className="px-2 py-1 rounded text-[11px] border border-rose-500/40 text-rose-300 hover:bg-rose-500/10"
                      >
                        Reject
                      </button>
                      <button
                        onClick={() => reviewPair(c.id, 'insufficient_evidence')}
                        className="px-2 py-1 rounded text-[11px] border border-slate-600 text-slate-300 hover:bg-slate-700/40"
                      >
                        Insufficient Evidence
                      </button>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
