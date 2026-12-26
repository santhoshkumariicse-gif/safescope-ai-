import React, { useEffect, useState } from 'react';
import { Download, FileBarChart2, Plus } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { EmptyState, ErrorBanner } from '../components/UI';

export default function Reports() {
  const { demoMode } = useAuth();
  const [reports, setReports] = useState([]);
  const [title, setTitle] = useState('SafeScope AI Security Assessment Report');
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);

  const load = async () => {
    if (demoMode) return;
    try {
      const res = await api.get('/reports');
      setReports(res.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode]);

  const generateReport = async (e) => {
    e.preventDefault();
    setCreating(true);
    setError('');
    try {
      await api.post('/reports/generate', { title });
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const downloadPdf = async (report) => {
    try {
      const res = await api.get(`/reports/${report.id}/download`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = report.file_name || `safescope-report-${report.id}.pdf`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Reports (PDF)</h1>
        <p className="text-sm text-slate-400 mt-1">
          Generate downloadable ReportLab PDF summaries from stored findings and correlations.
        </p>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      {!demoMode && (
        <form onSubmit={generateReport} className="cyber-card p-5 flex flex-col sm:flex-row sm:items-end gap-3">
          <div className="flex-1">
            <label htmlFor="report-title" className="block text-xs text-slate-300 mb-1">
              Report Title
            </label>
            <input
              id="report-title"
              name="title"
              className="cyber-input w-full"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              required
            />
          </div>
          <button type="submit" disabled={creating} className="cyber-btn-primary">
            <Plus className="w-4 h-4" />
            {creating ? 'Generating...' : 'Generate PDF Report'}
          </button>
        </form>
      )}

      {reports.length === 0 ? (
        <EmptyState
          icon={FileBarChart2}
          title="No reports generated yet"
          description="Generate a PDF security report to export current findings, correlation pairs, and verification statuses."
        />
      ) : (
        <div className="space-y-3">
          {reports.map((r) => (
            <div key={r.id} className="cyber-card p-4 flex items-center justify-between gap-4">
              <div>
                <p className="text-sm font-semibold text-white">{r.title}</p>
                <p className="text-xs text-slate-400 mt-0.5">
                  Findings included: {r.findings_count} • {new Date(r.created_at).toLocaleString()}
                </p>
              </div>
              <button onClick={() => downloadPdf(r)} className="cyber-btn-secondary text-xs">
                <Download className="w-4 h-4" />
                Download PDF
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
