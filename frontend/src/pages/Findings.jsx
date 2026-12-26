import React, { useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldAlert } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { DEMO_MODE_ALLOWED, useAuth } from '../context/AuthContext';
import { SAMPLE_DASHBOARD } from '../data/sampleData';
import { EmptyState, ErrorBanner, Modal, SeverityBadge, StatusBadge } from '../components/UI';

export default function Findings() {
  const { demoMode } = useAuth();
  const useDemo = DEMO_MODE_ALLOWED && demoMode;
  const [findings, setFindings] = useState(useDemo ? SAMPLE_DASHBOARD.recent_findings : []);
  const [totalCount, setTotalCount] = useState(useDemo ? SAMPLE_DASHBOARD.recent_findings.length : 0);
  const [offset, setOffset] = useState(0);
  const pageSize = 25;
  const [filterSeverity, setFilterSeverity] = useState('');
  const [filterSource, setFilterSource] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);
  const [shapData, setShapData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const load = async (nextOffset = offset) => {
    if (demoMode) {
      setFindings(SAMPLE_DASHBOARD.recent_findings);
      setTotalCount(SAMPLE_DASHBOARD.recent_findings.length);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const params = { limit: pageSize, offset: nextOffset };
      if (filterSeverity) params.severity = filterSeverity;
      if (filterSource) params.source = filterSource;
      if (search.trim()) params.search = search.trim();
      const res = await api.get('/findings/paginated', { params });
      setFindings(res.data.items);
      setTotalCount(res.data.total);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setOffset(0);
    load(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode, filterSeverity, filterSource, search]);

  const openDetails = async (item) => {
    setSelected(item);
    setShapData(null);
    if (!demoMode) {
      try {
        const res = await api.get(`/ml/explain/${item.id}`);
        setShapData(res.data);
      } catch {
        setShapData(null);
      }
    }
  };

  const updateVerification = async (id, verification_status) => {
    if (demoMode) return;
    try {
      const res = await api.patch(`/findings/${id}`, { verification_status });
      setSelected(res.data);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const filtered = demoMode
    ? findings.filter((f) => {
        if (!search) return true;
        const q = search.toLowerCase();
        return (
          (f.title || '').toLowerCase().includes(q) ||
          (f.category || '').toLowerCase().includes(q) ||
          (f.file_path || '').toLowerCase().includes(q) ||
          (f.endpoint || '').toLowerCase().includes(q)
        );
      })
    : findings;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerability Findings</h1>
          <p className="text-sm text-slate-400 mt-1">
            Severity, ML confidence, and verification status are tracked separately for accuracy.
          </p>
        </div>
        <button onClick={load} disabled={loading} className="cyber-btn-secondary">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      <div className="cyber-card p-4 grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
          <input
            className="cyber-input pl-9"
            placeholder="Search title, category, file, URL..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select
          className="cyber-input"
          value={filterSeverity}
          onChange={(e) => setFilterSeverity(e.target.value)}
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          className="cyber-input"
          value={filterSource}
          onChange={(e) => setFilterSource(e.target.value)}
        >
          <option value="">All Scanners</option>
          <option value="semgrep">Semgrep (SAST)</option>
          <option value="owasp_zap">OWASP ZAP (DAST)</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No findings match filters"
          description="Scanner alerts appear here after running authorized SAST or DAST scans."
        />
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-cyber-surface text-slate-400 border-b border-cyber-border">
                <tr>
                  <th className="py-3 px-4">Finding</th>
                  <th className="py-3 px-4">Source</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">ML Triage</th>
                  <th className="py-3 px-4">Verification</th>
                  <th className="py-3 px-4">Lifecycle</th>
                  <th className="py-3 px-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/60">
                {filtered.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-800/40">
                    <td className="py-3 px-4">
                      <p className="font-medium text-slate-100">{f.title}</p>
                      <p className="text-xs text-slate-400 font-mono truncate max-w-xs">
                        {f.file_path ? `${f.file_path}${f.line_number ? `:${f.line_number}` : ''}` : f.endpoint || f.rule_id}
                      </p>
                    </td>
                    <td className="py-3 px-4 uppercase font-mono text-xs text-cyan-400">{f.source}</td>
                    <td className="py-3 px-4">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="py-3 px-4">
                      {f.ml_prediction ? (
                        <div className="space-y-1">
                          <StatusBadge status={f.ml_prediction} />
                          {f.ml_confidence != null && (
                            <p className="text-[11px] text-slate-400">
                              {(f.ml_confidence * 100).toFixed(1)}% conf.
                            </p>
                          )}
                        </div>
                      ) : (
                        <span className="text-xs text-slate-500">Not scored</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={f.verification_status} />
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={f.lifecycle_status} />
                    </td>
                    <td className="py-3 px-4">
                      <button
                        onClick={() => openDetails(f)}
                        className="text-cyan-400 hover:text-cyan-300 text-xs font-semibold"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!demoMode && totalCount > pageSize && (
            <div className="flex items-center justify-between px-4 py-3 border-t border-cyber-border text-xs text-slate-400">
              <span>
                Showing {offset + 1}–{Math.min(offset + pageSize, totalCount)} of {totalCount} findings
              </span>
              <div className="flex gap-2">
                <button
                  disabled={offset === 0 || loading}
                  onClick={() => {
                    const next = Math.max(0, offset - pageSize);
                    setOffset(next);
                    load(next);
                  }}
                  className="cyber-btn-secondary py-1 px-2.5 text-xs"
                >
                  Previous
                </button>
                <button
                  disabled={offset + pageSize >= totalCount || loading}
                  onClick={() => {
                    const next = offset + pageSize;
                    setOffset(next);
                    load(next);
                  }}
                  className="cyber-btn-secondary py-1 px-2.5 text-xs"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      <Modal open={Boolean(selected)} title="Finding Evidence & Review" onClose={() => setSelected(null)}>
        {selected && (
          <div className="space-y-4 text-xs sm:text-sm">
            <div>
              <p className="text-base font-semibold text-white">{selected.title}</p>
              <p className="text-slate-400 mt-1">{selected.description || 'No additional description.'}</p>
            </div>
            <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <div>
                <p className="text-slate-400 text-xs">Severity</p>
                <div className="mt-1"><SeverityBadge severity={selected.severity} /></div>
              </div>
              <div>
                <p className="text-slate-400 text-xs">Verification Status</p>
                <div className="mt-1"><StatusBadge status={selected.verification_status} /></div>
              </div>
              <div>
                <p className="text-slate-400 text-xs">ML Prediction</p>
                <div className="mt-1">
                  {selected.ml_prediction ? <StatusBadge status={selected.ml_prediction} /> : 'Model not run'}
                </div>
              </div>
              <div>
                <p className="text-slate-400 text-xs">ML Confidence</p>
                <p className="mt-1 text-slate-100 font-mono">
                  {selected.ml_confidence != null ? `${(selected.ml_confidence * 100).toFixed(1)}%` : 'N/A'}
                </p>
              </div>
            </div>
            {selected.evidence && (
              <div>
                <p className="text-xs font-semibold text-slate-300 mb-1">Scanner Evidence</p>
                <pre className="p-3 rounded-lg bg-black/50 border border-cyber-border text-xs font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap">
                  {selected.evidence}
                </pre>
              </div>
            )}
            {shapData && (
              <div className="p-3 rounded-lg bg-violet-500/10 border border-violet-500/30">
                <p className="text-xs font-semibold text-violet-200 mb-1">
                  SHAP Explanation (Triage aid only — not proof of vulnerability)
                </p>
                <p className="text-xs text-slate-300 mb-2">{shapData.summary}</p>
                <div className="space-y-1">
                  {(shapData.contributions || []).slice(0, 5).map((c) => (
                    <div key={c.feature} className="flex justify-between text-xs font-mono">
                      <span className="text-slate-300">{c.feature}</span>
                      <span className={c.shap_value >= 0 ? 'text-rose-300' : 'text-emerald-300'}>
                        {c.shap_value >= 0 ? '+' : ''}
                        {c.shap_value.toFixed(4)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {!demoMode && (
              <div>
                <p className="text-xs font-semibold text-slate-300 mb-2">Analyst Verification</p>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => updateVerification(selected.id, 'confirmed')}
                    className="cyber-btn-danger text-xs"
                  >
                    Mark Confirmed
                  </button>
                  <button
                    onClick={() => updateVerification(selected.id, 'needs_review')}
                    className="cyber-btn-secondary text-xs"
                  >
                    Needs Review
                  </button>
                  <button
                    onClick={() => updateVerification(selected.id, 'false_positive')}
                    className="cyber-btn-secondary text-xs"
                  >
                    Mark False Positive
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
