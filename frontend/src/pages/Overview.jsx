import React, { useEffect, useState } from 'react';
import {
  Activity,
  GitBranch,
  Globe,
  Link2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import api, { extractErrorMessage } from '../api/client';
import { DEMO_MODE_ALLOWED, useAuth } from '../context/AuthContext';
import { SAMPLE_DASHBOARD } from '../data/sampleData';
import { EmptyState, ErrorBanner, SeverityBadge, StatCard, StatusBadge } from '../components/UI';

const SEVERITY_COLORS = {
  Critical: '#f43f5e',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#22d3ee',
  Info: '#64748b',
};

const ML_COLORS = ['#f43f5e', '#f59e0b', '#10b981', '#64748b'];

export default function Overview() {
  const { demoMode } = useAuth();
  const useDemo = DEMO_MODE_ALLOWED && demoMode;
  const [data, setData] = useState(useDemo ? SAMPLE_DASHBOARD : null);
  const [loading, setLoading] = useState(!useDemo);
  const [error, setError] = useState('');

  const loadDashboard = async () => {
    if (useDemo) {
      setData(SAMPLE_DASHBOARD);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/dashboard/overview');
      setData(res.data);
    } catch (err) {
      setData(null);
      setError(extractErrorMessage(err, 'Failed to load dashboard overview.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [useDemo]);

  const summary = data?.summary || {};
  const sevData = data?.severity_distribution || [];
  const mlData = data?.ml_distribution || [];
  const recentFindings = data?.recent_findings || [];
  const recentScans = data?.recent_scans || [];
  const isCompletelyEmpty =
    !loading &&
    !error &&
    data !== null &&
    (summary.repositories_count ?? 0) === 0 &&
    (summary.websites_count ?? 0) === 0 &&
    (summary.total_findings ?? 0) === 0 &&
    (summary.correlated_count ?? 0) === 0 &&
    recentScans.length === 0 &&
    recentFindings.length === 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time posture across authorized repositories, websites, correlations, and ML triage.
          </p>
        </div>
        <button onClick={loadDashboard} disabled={loading} className="cyber-btn-secondary">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      {loading && !data ? (
        <div className="cyber-card p-10 text-center text-sm text-slate-400">
          Loading live security overview...
        </div>
      ) : error && !data ? (
        <EmptyState
          icon={ShieldAlert}
          title="Unable to load live scan data"
          description={error}
        />
      ) : isCompletelyEmpty ? (
        <EmptyState
          icon={Activity}
          title="No scan data available yet"
          description="No scan data available yet. Start an authorized scan to see results."
        />
      ) : (
      <>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Repositories"
          value={summary.repositories_count ?? 0}
          subtitle="Connected GitHub targets"
          icon={GitBranch}
          accent="cyan"
        />
        <StatCard
          label="Monitored Sites"
          value={summary.websites_count ?? 0}
          subtitle="Authorized web endpoints"
          icon={Globe}
          accent="blue"
        />
        <StatCard
          label="Total Findings"
          value={summary.total_findings ?? 0}
          subtitle={`${summary.critical_high_count ?? 0} critical/high severity`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          label="Correlated Pairs"
          value={summary.correlated_count ?? 0}
          subtitle={`${summary.scans_completed ?? 0} scans completed`}
          icon={Link2}
          accent="purple"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-4">
            Findings by Scanner Severity
          </h2>
          <div className="h-64">
            {sevData.some((d) => d.value > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sevData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2f4f" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    cursor={{ fill: 'rgba(255, 255, 255, 0.05)' }}
                    contentStyle={{
                      backgroundColor: '#0d1526',
                      border: '1px solid #1e2f4f',
                      borderRadius: '8px',
                    }}
                  />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                    {sevData.map((entry) => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#22d3ee'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-slate-500 text-center px-4">
                No scan data available yet. Start an authorized scan to see results.
              </div>
            )}
          </div>
        </div>

        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-4">
            ML Triage Classification (Separate from Severity)
          </h2>
          <div className="h-64">
            {mlData.some((d) => d.value > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={mlData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    outerRadius={72}
                    label={({ name, value }) => {
                      const short = name === 'needs_manual_review' ? 'review' : name === 'likely_false_positive' ? 'likely FP' : name === 'likely_valid' ? 'likely valid' : name.replaceAll('_', ' ');
                      return `${short}: ${value}`;
                    }}
                  >
                    {mlData.map((_, i) => (
                      <Cell key={i} fill={ML_COLORS[i % ML_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    cursor={{ fill: 'rgba(255, 255, 255, 0.05)' }}
                    contentStyle={{
                      backgroundColor: '#0d1526',
                      border: '1px solid #1e2f4f',
                      borderRadius: '8px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                No ML classifications yet. Train and load the model in Phase 10.
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-4 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            Recent Findings
          </h2>
          <div className="space-y-3">
            {recentFindings.length === 0 ? (
              <p className="text-sm text-slate-500 py-6 text-center">No scan data available yet. Start an authorized scan to see results.</p>
            ) : (
              recentFindings.map((f) => (
                <div
                  key={f.id}
                  className="p-3.5 rounded-lg bg-cyber-surface border border-cyber-border flex flex-col gap-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-sm font-medium text-slate-100">{f.title}</p>
                    <SeverityBadge severity={f.severity} />
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <span className="uppercase font-mono text-cyan-400">{f.source}</span>
                    <span>•</span>
                    <StatusBadge status={f.verification_status} />
                    {f.ml_prediction && <StatusBadge status={f.ml_prediction} />}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-4 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            Recent Security Scans
          </h2>
          <div className="space-y-3">
            {recentScans.length === 0 ? (
              <p className="text-sm text-slate-500 py-6 text-center">No scans executed yet.</p>
            ) : (
              recentScans.map((s) => (
                <div
                  key={s.id}
                  className="p-3.5 rounded-lg bg-cyber-surface border border-cyber-border flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-100 truncate">
                      {s.target_name || `Target #${s.id}`}
                    </p>
                    <p className="text-xs text-slate-400 mt-0.5 uppercase font-mono">
                      {s.scan_type} • {s.findings_count ?? 0} findings
                    </p>
                  </div>
                  <StatusBadge status={s.status} />
                </div>
              ))
            )}
          </div>
        </div>
      </div>
      </>
      )}
    </div>
  );
}
