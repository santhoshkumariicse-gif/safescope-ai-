import React, { useEffect, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { DEMO_MODE_ALLOWED, useAuth } from '../context/AuthContext';
import { SAMPLE_DASHBOARD } from '../data/sampleData';
import { EmptyState, ErrorBanner, StatusBadge } from '../components/UI';

export default function Scans() {
  const { demoMode } = useAuth();
  const useDemo = DEMO_MODE_ALLOWED && demoMode;
  const [scans, setScans] = useState(useDemo ? SAMPLE_DASHBOARD.recent_scans : []);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const load = async () => {
    if (demoMode) {
      setScans(SAMPLE_DASHBOARD.recent_scans);
      return;
    }
    setLoading(true);
    try {
      const res = await api.get('/scans');
      setScans(res.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode]);

  const cancelScan = async (jobId) => {
    setError('');
    try {
      await api.post(`/scans/${jobId}/cancel`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Scan History</h1>
          <p className="text-sm text-slate-400 mt-1">
            Audit trail of SAST, DAST, correlation, and event-driven background scan jobs.
          </p>
        </div>
        <button onClick={load} disabled={loading} className="cyber-btn-secondary">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      {scans.length === 0 ? (
        <EmptyState
          icon={Activity}
          title="No scan jobs yet"
          description="Trigger a Semgrep SAST scan or OWASP ZAP DAST scan from Repositories or Website Monitoring."
        />
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-cyber-surface text-slate-400 border-b border-cyber-border">
                <tr>
                  <th className="py-3 px-4">ID</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Target</th>
                  <th className="py-3 px-4">Commit</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Findings</th>
                  <th className="py-3 px-4">Duration</th>
                  <th className="py-3 px-4">Notes</th>
                  <th className="py-3 px-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/60">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/40">
                    <td className="py-3 px-4 font-mono text-slate-400">#{s.id}</td>
                    <td className="py-3 px-4 uppercase font-mono text-cyan-400">{s.scan_type}</td>
                    <td className="py-3 px-4 text-slate-100">{s.target_name || '-'}</td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-400">
                      {s.commit_sha ? s.commit_sha.slice(0, 8) : '-'}
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="py-3 px-4 tabular-nums">{s.findings_count ?? 0}</td>
                    <td className="py-3 px-4 font-mono">
                      {s.duration_seconds != null ? `${s.duration_seconds.toFixed(2)}s` : '-'}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-400 max-w-xs truncate">
                      {s.error_message || s.trigger_source || '-'}
                    </td>
                    <td className="py-3 px-4">
                      {!demoMode && (s.status === 'queued' || s.status === 'running') ? (
                        <button
                          onClick={() => cancelScan(s.id)}
                          className="text-xs text-rose-400 hover:text-rose-300 font-semibold"
                        >
                          Cancel
                        </button>
                      ) : (
                        <span className="text-xs text-slate-600">-</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
