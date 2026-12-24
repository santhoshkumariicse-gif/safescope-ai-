import React, { useEffect, useState } from 'react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { ErrorBanner } from '../components/UI';

export default function Settings() {
  const { user, demoMode } = useAuth();
  const [health, setHealth] = useState(null);
  const [org, setOrg] = useState(null);
  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '' });
  const [pwError, setPwError] = useState('');
  const [pwInfo, setPwInfo] = useState('');

  useEffect(() => {
    if (demoMode) return;
    api
      .get('/health')
      .then((res) => setHealth(res.data))
      .catch(() => setHealth({ status: 'unreachable' }));
    api
      .get('/auth/organization')
      .then((res) => setOrg(res.data))
      .catch(() => setOrg(null));
  }, [demoMode]);

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPwError('');
    setPwInfo('');
    try {
      const res = await api.post('/auth/change-password', pwForm);
      if (res.data?.access_token) {
        localStorage.setItem('safescope_token', res.data.access_token);
      }
      setPwForm({ current_password: '', new_password: '' });
      setPwInfo('Password updated and previous sessions revoked.');
    } catch (err) {
      setPwError(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Platform Settings & Diagnostics</h1>
        <p className="text-sm text-slate-400 mt-1">
          Secrets and tokens are managed strictly through server-side environment variables.
        </p>
      </div>

      <div className="cyber-card p-5 space-y-3 text-sm">
        <h2 className="font-semibold text-white">Account Profile & Organization</h2>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
            <p className="text-slate-400">Name</p>
            <p className="mt-1 text-slate-100">{user?.full_name}</p>
          </div>
          <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
            <p className="text-slate-400">Role</p>
            <p className="mt-1 text-cyan-300 uppercase font-mono">{demoMode ? 'demo' : user?.role}</p>
          </div>
          <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
            <p className="text-slate-400">Organization</p>
            <p className="mt-1 text-slate-100">{demoMode ? 'Preview Only' : org?.name || `Org #${user?.organization_id ?? '-'}`}</p>
          </div>
        </div>
      </div>

      {!demoMode && (
        <div className="cyber-card p-5 space-y-3 text-sm">
          <h2 className="font-semibold text-white">Rotate Password</h2>
          <ErrorBanner message={pwError} onDismiss={() => setPwError('')} />
          {pwInfo && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              {pwInfo}
            </div>
          )}
          <form onSubmit={handlePasswordChange} className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
            <div>
              <label htmlFor="settings-current-pw" className="block text-xs text-slate-300 mb-1">Current Password</label>
              <input
                id="settings-current-pw"
                type="password"
                required
                className="cyber-input"
                value={pwForm.current_password}
                onChange={(e) => setPwForm({ ...pwForm, current_password: e.target.value })}
              />
            </div>
            <div>
              <label htmlFor="settings-new-pw" className="block text-xs text-slate-300 mb-1">New Password (min 8 chars)</label>
              <input
                id="settings-new-pw"
                type="password"
                minLength={8}
                required
                className="cyber-input"
                value={pwForm.new_password}
                onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })}
              />
            </div>
            <button type="submit" className="cyber-btn-primary">Update Password</button>
          </form>
        </div>
      )}

      <div className="cyber-card p-5 space-y-3 text-sm">
        <h2 className="font-semibold text-white">Backend Service Status</h2>
        {demoMode ? (
          <p className="text-xs text-slate-400">Unavailable in UI Preview Mode.</p>
        ) : (
          <pre className="p-3 rounded-lg bg-black/50 border border-cyber-border text-xs font-mono text-slate-300 overflow-x-auto">
            {JSON.stringify(health || { status: 'checking...' }, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
