import React, { useEffect, useState } from 'react';
import { GitBranch, KeyRound, Play, Plus, RefreshCw, ShieldOff, Trash2 } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { DEMO_MODE_ALLOWED, useAuth } from '../context/AuthContext';
import { SAMPLE_REPOS } from '../data/sampleData';
import { EmptyState, ErrorBanner, Modal, StatusBadge } from '../components/UI';

export default function Repositories() {
  const { demoMode, user } = useAuth();
  const useDemo = DEMO_MODE_ALLOWED && demoMode;
  const isAdmin = user?.role === 'admin';
  const [repos, setRepos] = useState(useDemo ? SAMPLE_REPOS : []);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [openModal, setOpenModal] = useState(false);
  const [webhookTarget, setWebhookTarget] = useState(null);
  const [webhookConfig, setWebhookConfig] = useState({ github_repo_id: '', github_owner_login: '' });
  const [webhookSecretOnce, setWebhookSecretOnce] = useState(null);
  const [form, setForm] = useState({
    name: '',
    github_url: '',
    github_repo_id: '',
    github_owner_login: '',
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
    const payload = {
      name: form.name,
      github_url: form.github_url,
      local_path: form.local_path || null,
      default_branch: form.default_branch,
      is_authorized: form.is_authorized,
      github_repo_id: form.github_repo_id ? Number(form.github_repo_id) : null,
      github_owner_login: form.github_owner_login || null,
    };
    try {
      await api.post('/repositories', payload);
      setOpenModal(false);
      setForm({
        name: '',
        github_url: '',
        github_repo_id: '',
        github_owner_login: '',
        local_path: '',
        default_branch: 'main',
        is_authorized: false,
      });
      setInfo('Repository registered successfully.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const openWebhookConfig = (repo) => {
    setError('');
    setWebhookTarget(repo);
    setWebhookConfig({
      github_repo_id: repo.github_repo_id ? String(repo.github_repo_id) : '',
      github_owner_login: repo.github_owner_login || '',
    });
  };

  const handleConfigureWebhook = async (e) => {
    e.preventDefault();
    if (!webhookTarget) return;
    setError('');
    setInfo('');
    try {
      const res = await api.post(`/repositories/${webhookTarget.id}/webhook`, {
        github_repo_id: webhookConfig.github_repo_id ? Number(webhookConfig.github_repo_id) : null,
        github_owner_login: webhookConfig.github_owner_login || null,
      });
      setWebhookTarget(null);
      setWebhookSecretOnce(res.data);
      setInfo('Per-repository webhook configured. Copy the secret now; it will not be shown again.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const handleRotateWebhook = async (repoId) => {
    setError('');
    setInfo('');
    try {
      const res = await api.post(`/repositories/${repoId}/webhook/rotate`);
      setWebhookSecretOnce(res.data);
      setInfo('Webhook secret rotated. Previous secret remains valid briefly during cutover.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const handleRevokeWebhook = async (repoId) => {
    setError('');
    setInfo('');
    try {
      await api.post(`/repositories/${repoId}/webhook/revoke`);
      setInfo('Repository webhook route and secrets revoked.');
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
            Connect authorized GitHub repositories with per-repo HMAC webhook routing and Semgrep SAST scanning.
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
                <span
                  className={`px-2 py-0.5 rounded border ${
                    r.webhook_active
                      ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                      : 'bg-slate-800 border-slate-700 text-slate-400'
                  }`}
                >
                  {r.webhook_active ? 'Webhook Active' : 'No Per-Repo Webhook'}
                </span>
                {r.github_repo_id && (
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono">
                    GH ID: {r.github_repo_id}
                  </span>
                )}
                {r.local_path && (
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono truncate max-w-full">
                    {r.local_path}
                  </span>
                )}
              </div>
              {r.webhook_active && r.webhook_route_id && (
                <p className="text-[11px] font-mono text-cyan-400/90 break-all">
                  Route: /api/v1/webhooks/github/{r.webhook_route_id}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2 pt-2">
                <button
                  onClick={() => triggerSAST(r.id)}
                  disabled={demoMode}
                  className="cyber-btn-primary text-xs px-3 py-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  Run Semgrep SAST
                </button>
                {!demoMode && isAdmin && (
                  <>
                    <button
                      onClick={() => openWebhookConfig(r)}
                      className="cyber-btn-secondary text-xs px-3 py-1.5"
                    >
                      <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                      {r.webhook_active ? 'Reconfigure Webhook' : 'Configure Webhook'}
                    </button>
                    {r.webhook_active && (
                      <>
                        <button
                          onClick={() => handleRotateWebhook(r.id)}
                          className="cyber-btn-secondary text-xs px-3 py-1.5"
                        >
                          <RefreshCw className="w-3.5 h-3.5 text-amber-400" />
                          Rotate Secret
                        </button>
                        <button
                          onClick={() => handleRevokeWebhook(r.id)}
                          className="cyber-btn-danger text-xs px-3 py-1.5"
                        >
                          <ShieldOff className="w-3.5 h-3.5" />
                          Revoke
                        </button>
                      </>
                    )}
                  </>
                )}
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
            No webhook events received yet. Configure each repository&apos;s opaque route{' '}
            <code className="text-cyan-400">/api/v1/webhooks/github/&lt;route-id&gt;</code> in GitHub.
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="repo-github-id" className="block text-xs text-slate-300 mb-1">
                GitHub Numeric Repo ID (optional)
              </label>
              <input
                id="repo-github-id"
                name="github_repo_id"
                type="number"
                min="1"
                className="cyber-input"
                value={form.github_repo_id}
                onChange={(e) => setForm({ ...form, github_repo_id: e.target.value })}
                placeholder="123456789"
              />
            </div>
            <div>
              <label htmlFor="repo-github-owner" className="block text-xs text-slate-300 mb-1">
                GitHub Owner Login (optional)
              </label>
              <input
                id="repo-github-owner"
                name="github_owner_login"
                className="cyber-input"
                value={form.github_owner_login}
                onChange={(e) => setForm({ ...form, github_owner_login: e.target.value })}
                placeholder="your-org"
              />
            </div>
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

      <Modal
        open={Boolean(webhookTarget)}
        title={`Configure Per-Repo Webhook: ${webhookTarget?.name || ''}`}
        onClose={() => setWebhookTarget(null)}
      >
        <form onSubmit={handleConfigureWebhook} className="space-y-4">
          <p className="text-xs text-slate-400">
            Generates a unique opaque webhook route and encrypted HMAC-SHA256 secret bound strictly to this repository and organization.
          </p>
          <div>
            <label htmlFor="wh-github-repo-id" className="block text-xs text-slate-300 mb-1">
              Immutable GitHub Repository ID (recommended)
            </label>
            <input
              id="wh-github-repo-id"
              name="github_repo_id"
              type="number"
              min="1"
              className="cyber-input"
              value={webhookConfig.github_repo_id}
              onChange={(e) => setWebhookConfig({ ...webhookConfig, github_repo_id: e.target.value })}
              placeholder="e.g. 987654321"
            />
          </div>
          <div>
            <label htmlFor="wh-github-owner" className="block text-xs text-slate-300 mb-1">
              GitHub Owner / Organization Login (recommended)
            </label>
            <input
              id="wh-github-owner"
              name="github_owner_login"
              className="cyber-input"
              value={webhookConfig.github_owner_login}
              onChange={(e) => setWebhookConfig({ ...webhookConfig, github_owner_login: e.target.value })}
              placeholder="e.g. your-org"
            />
          </div>
          <button type="submit" className="w-full cyber-btn-primary">
            Generate Webhook Route &amp; Secret
          </button>
        </form>
      </Modal>

      <Modal
        open={Boolean(webhookSecretOnce)}
        title="One-Time Webhook Secret"
        onClose={() => setWebhookSecretOnce(null)}
      >
        {webhookSecretOnce && (
          <div className="space-y-4">
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              Save this secret in GitHub now. For security, SafeScope encrypts it at rest and will never display it again after you close this dialog.
            </div>
            <div>
              <p className="text-xs text-slate-400 mb-1">Webhook Payload URL Path</p>
              <code className="block p-2 rounded bg-cyber-surface border border-cyber-border text-xs text-cyan-400 break-all">
                {webhookSecretOnce.webhook_path}
              </code>
            </div>
            <div>
              <p className="text-xs text-slate-400 mb-1">Webhook Secret (shown once)</p>
              <code className="block p-2 rounded bg-cyber-surface border border-cyber-border text-xs text-emerald-300 break-all">
                {webhookSecretOnce.webhook_secret}
              </code>
            </div>
            <button
              type="button"
              onClick={() => setWebhookSecretOnce(null)}
              className="w-full cyber-btn-primary"
            >
              I Have Saved This Secret
            </button>
          </div>
        )}
      </Modal>
    </div>
  );
}
