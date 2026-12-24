import React, { useEffect, useState } from 'react';
import { GitBranch, Play, Plus, Trash2 } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { SAMPLE_REPOS } from '../data/sampleData';
import { EmptyState, ErrorBanner, Modal, StatusBadge } from '../components/UI';

export default function Repositories() {
  const { demoMode } = useAuth();
  const [repos, setRepos] = useState(demoMode ? SAMPLE_REPOS : []);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [openModal, setOpenModal] = useState(false);
  const [form, setForm] = useState({
    name: '',
    github_url: '',
    local_path: '',
    default_branch: 'main',
    is_authorized: false,
  });

  const load = async () => {
    if (demoMode) {
      setRepos(SAMPLE_REPOS);
      return;
    }
    try {
      const [repoRes, evRes] = await Promise.all([
        api.get('/repositories'),
        api.get('/webhooks/events'),
      ]);
      setRepos(repoRes.data);
      setEvents(evRes.data);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load repositories.'));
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
    if (!form.is_authorized) {
      setError('You must confirm explicit authorization to scan this repository.');
      return;
    }
    try {
      await api.post('/repositories', form);
      setOpenModal(false);
      setForm({ name: '', github_url: '', local_path: '', default_branch: 'main', is_authorized: false });
      setInfo('Repository registered successfully.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const triggerSAST = async (repoId) => {
    if (demoMode) return;
    setError('');
    setInfo('');
    try {
      const res = await api.post(`/scans/sast/${repoId}`);
      setInfo(`SAST scan queued/completed (Scan #${res.data.id}: ${res.data.status}).`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const handleDelete = async (repoId) => {
    if (demoMode) return;
    try {
      await api.delete(`/repositories/${repoId}`);
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Repositories</h1>
          <p className="text-sm text-slate-400 mt-1">
            Connect authorized GitHub repositories for webhook events and Semgrep SAST scanning.
          </p>
        </div>
        <button
          onClick={() => setOpenModal(true)}
          disabled={demoMode}
          className="cyber-btn-primary"
        >
          <Plus className="w-4 h-4" />
          Add Repository
        </button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      {info && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {info}
        </div>
      )}

      {repos.length === 0 ? (
        <EmptyState
          icon={GitBranch}
          title="No repositories registered"
          description="Register an authorized local or GitHub repository to run Semgrep SAST scans and receive webhook events."
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {repos.map((r) => (
            <div key={r.id} className="cyber-card p-5 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="text-base font-semibold text-white truncate">{r.name}</h3>
                  <p className="text-xs text-slate-400 truncate mt-0.5">{r.github_url}</p>
                </div>
                <StatusBadge status={r.last_scan_status || 'queued'} />
              </div>
              <div className="flex flex-wrap gap-2 text-xs text-slate-400">
                <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">
                  branch: {r.default_branch}
                </span>
                <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                  {r.is_authorized ? 'Authorized' : 'Unauthorized'}
                </span>
                {r.local_path && (
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono truncate max-w-full">
                    {r.local_path}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 pt-2">
                <button
                  onClick={() => triggerSAST(r.id)}
                  disabled={demoMode}
                  className="cyber-btn-primary text-xs px-3 py-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  Run Semgrep SAST
                </button>
                <button
                  onClick={() => handleDelete(r.id)}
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

      <div className="cyber-card p-5">
        <h2 className="text-sm font-semibold text-slate-100 mb-3">Recent GitHub Webhook Events</h2>
        {events.length === 0 ? (
          <p className="text-xs text-slate-500">
            No webhook events received yet. Configure GitHub webhooks to POST to{' '}
            <code className="text-cyan-400">/api/v1/webhooks/github</code>.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-cyber-border">
                <tr>
                  <th className="py-2 pr-4">Delivery ID</th>
                  <th className="py-2 pr-4">Event</th>
                  <th className="py-2 pr-4">Repository</th>
                  <th className="py-2 pr-4">Commit</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/60">
                {events.map((ev) => (
                  <tr key={ev.id} className="text-slate-300">
                    <td className="py-2 pr-4 font-mono">{ev.delivery_id.slice(0, 12)}...</td>
                    <td className="py-2 pr-4">{ev.event_type}</td>
                    <td className="py-2 pr-4">{ev.repository_full_name}</td>
                    <td className="py-2 pr-4 font-mono">{ev.commit_sha?.slice(0, 8) || '-'}</td>
                    <td className="py-2">
                      <StatusBadge status={ev.processing_status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Modal open={openModal} title="Register Authorized Repository" onClose={() => setOpenModal(false)}>
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <label htmlFor="repo-name" className="block text-xs text-slate-300 mb-1">Repository Name</label>
            <input
              id="repo-name"
              name="name"
              required
              className="cyber-input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="my-test-repo"
            />
          </div>
          <div>
            <label htmlFor="repo-github-url" className="block text-xs text-slate-300 mb-1">GitHub URL</label>
            <input
              id="repo-github-url"
              name="github_url"
              required
              type="url"
              className="cyber-input"
              value={form.github_url}
              onChange={(e) => setForm({ ...form, github_url: e.target.value })}
              placeholder="https://github.com/your-user/test-repo"
            />
          </div>
          <div>
            <label htmlFor="repo-local-path" className="block text-xs text-slate-300 mb-1">
              Local Scan Path (optional, inside SEMGREP_ALLOWED_BASE_DIR)
            </label>
            <input
              id="repo-local-path"
              name="local_path"
              className="cyber-input"
              value={form.local_path}
              onChange={(e) => setForm({ ...form, local_path: e.target.value })}
              placeholder="./workspaces/test-repo"
            />
          </div>
          <div>
            <label htmlFor="repo-default-branch" className="block text-xs text-slate-300 mb-1">Default Branch</label>
            <input
              id="repo-default-branch"
              name="default_branch"
              className="cyber-input"
              value={form.default_branch}
              onChange={(e) => setForm({ ...form, default_branch: e.target.value })}
            />
          </div>
          <label htmlFor="repo-is-authorized" className="flex items-start gap-2.5 text-xs text-slate-300">
            <input
              id="repo-is-authorized"
              name="is_authorized"
              type="checkbox"
              checked={form.is_authorized}
              onChange={(e) => setForm({ ...form, is_authorized: e.target.checked })}
              className="mt-0.5 rounded border-slate-600"
            />
            <span>I confirm I own this repository or have explicit permission to scan it.</span>
          </label>
          <button type="submit" className="w-full cyber-btn-primary">
            Register Repository
          </button>
        </form>
      </Modal>
    </div>
  );
}
