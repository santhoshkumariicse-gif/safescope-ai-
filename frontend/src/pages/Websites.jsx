import React, { useEffect, useState } from 'react';
import { CheckCircle2, Globe, Play, Plus, Trash2 } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { SAMPLE_WEBSITES } from '../data/sampleData';
import { EmptyState, ErrorBanner, Modal, StatusBadge } from '../components/UI';

export default function Websites() {
  const { demoMode } = useAuth();
  const [sites, setSites] = useState(demoMode ? SAMPLE_WEBSITES : []);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [openModal, setOpenModal] = useState(false);
  const [form, setForm] = useState({
    name: '',
    url: '',
    environment: 'staging',
    active_scan_approved: false,
  });

  const load = async () => {
    if (demoMode) {
      setSites(SAMPLE_WEBSITES);
      return;
    }
    try {
      const res = await api.get('/websites');
      setSites(res.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    try {
      await api.post('/websites', form);
      setOpenModal(false);
      setForm({ name: '', url: '', environment: 'staging', active_scan_approved: false });
      setInfo('Website added. Verify ownership before running DAST scans.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const verifySite = async (id, token) => {
    setError('');
    setInfo('');
    try {
      await api.post(`/websites/${id}/verify`, { verification_token: token });
      setInfo('Website ownership verified.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const triggerDAST = async (id, mode = 'passive') => {
    setError('');
    setInfo('');
    try {
      const res = await api.post(`/scans/dast/${id}`, { mode });
      setInfo(`DAST ${mode} scan finished (Scan #${res.data.id}: ${res.data.status}).`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const handleDelete = async (id) => {
    try {
      await api.delete(`/websites/${id}`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Website Monitoring (DAST)</h1>
          <p className="text-sm text-slate-400 mt-1">
            Ownership-verified targets protected against SSRF and private-IP abuse. Passive scan by default.
          </p>
        </div>
        <button onClick={() => setOpenModal(true)} disabled={demoMode} className="cyber-btn-primary">
          <Plus className="w-4 h-4" />
          Add Website
        </button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      {info && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {info}
        </div>
      )}

      {sites.length === 0 ? (
        <EmptyState
          icon={Globe}
          title="No websites monitored yet"
          description="Register an authorized staging website (e.g., local OWASP Juice Shop with lab mode enabled) to run controlled OWASP ZAP scans."
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {sites.map((site) => (
            <div key={site.id} className="cyber-card p-5 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="text-base font-semibold text-white truncate">{site.name}</h3>
                  <p className="text-xs text-slate-400 truncate font-mono">{site.url}</p>
                </div>
                <StatusBadge status={site.last_scan_status || 'queued'} />
              </div>

              <div className="flex flex-wrap gap-2 text-xs">
                <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 capitalize">
                  {site.environment}
                </span>
                <span
                  className={`px-2 py-0.5 rounded border ${
                    site.ownership_verified
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                      : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                  }`}
                >
                  {site.ownership_verified ? 'Ownership Verified' : 'Pending Verification'}
                </span>
                {site.active_scan_approved && (
                  <span className="px-2 py-0.5 rounded bg-rose-500/10 border border-rose-500/30 text-rose-300">
                    Active Scan Approved
                  </span>
                )}
              </div>

              {!site.ownership_verified && site.verification_token && (
                <div className="p-2.5 rounded-lg bg-cyber-surface border border-cyber-border text-xs text-slate-300">
                  Verification token:{' '}
                  <code className="text-cyan-400 break-all">{site.verification_token}</code>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                {!site.ownership_verified && !demoMode && (
                  <button
                    onClick={() => verifySite(site.id, site.verification_token)}
                    className="cyber-btn-secondary text-xs px-3 py-1.5"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    Confirm Ownership
                  </button>
                )}
                <button
                  onClick={() => triggerDAST(site.id, 'passive')}
                  disabled={demoMode || !site.ownership_verified}
                  className="cyber-btn-primary text-xs px-3 py-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  Passive Scan
                </button>
                <button
                  onClick={() => handleDelete(site.id)}
                  disabled={demoMode}
                  className="cyber-btn-danger text-xs px-3 py-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Remove
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal open={openModal} title="Register Authorized Website" onClose={() => setOpenModal(false)}>
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <label htmlFor="website-name" className="block text-xs text-slate-300 mb-1">Display Name</label>
            <input
              id="website-name"
              name="name"
              required
              className="cyber-input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="OWASP Juice Shop Lab"
            />
          </div>
          <div>
            <label htmlFor="website-url" className="block text-xs text-slate-300 mb-1">Target URL</label>
            <input
              id="website-url"
              name="url"
              required
              type="url"
              className="cyber-input"
              value={form.url}
              onChange={(e) => setForm({ ...form, url: e.target.value })}
              placeholder="https://staging.example.com"
            />
          </div>
          <div>
            <label htmlFor="website-environment" className="block text-xs text-slate-300 mb-1">Environment</label>
            <select
              id="website-environment"
              name="environment"
              className="cyber-input"
              value={form.environment}
              onChange={(e) => setForm({ ...form, environment: e.target.value })}
            >
              <option value="staging">Staging</option>
              <option value="local_lab">Local Lab (Juice Shop / WebGoat)</option>
              <option value="production">Production (Passive Only)</option>
            </select>
          </div>
          <label htmlFor="website-active-scan-approved" className="flex items-start gap-2.5 text-xs text-slate-300">
            <input
              id="website-active-scan-approved"
              name="active_scan_approved"
              type="checkbox"
              checked={form.active_scan_approved}
              onChange={(e) => setForm({ ...form, active_scan_approved: e.target.checked })}
              className="mt-0.5 rounded border-slate-600"
            />
            <span>Approve isolated active scanning (never enable for production systems).</span>
          </label>
          <button type="submit" className="w-full cyber-btn-primary">
            Register Website
          </button>
        </form>
      </Modal>
    </div>
  );
}
