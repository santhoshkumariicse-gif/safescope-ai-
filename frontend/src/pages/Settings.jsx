import React, { useEffect, useState } from 'react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { ErrorBanner } from '../components/UI';

export default function Settings() {
  const { user, demoMode, applySession } = useAuth();
  const [health, setHealth] = useState(null);
  const [org, setOrg] = useState(null);
  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '' });
  const [pwError, setPwError] = useState('');
  const [pwInfo, setPwInfo] = useState('');

  const [mfaStatus, setMfaStatus] = useState({ mfa_enabled: false, recovery_codes_remaining: 0 });
  const [mfaPassword, setMfaPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [regenPassword, setRegenPassword] = useState('');
  const [regenCode, setRegenCode] = useState('');
  const [pendingSecret, setPendingSecret] = useState(null);
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [mfaError, setMfaError] = useState('');
  const [mfaInfo, setMfaInfo] = useState('');

  const loadMfaStatus = () => {
    if (demoMode) return;
    api
      .get('/auth/mfa/status')
      .then((res) => setMfaStatus(res.data))
      .catch(() => {});
  };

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
    loadMfaStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode]);

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPwError('');
    setPwInfo('');
    try {
      const res = await api.post('/auth/change-password', pwForm);
      if (res.data?.access_token && res.data?.user) {
        applySession(res.data.access_token, res.data.user);
      }
      setPwForm({ current_password: '', new_password: '' });
      setPwInfo('Password updated and previous sessions revoked.');
    } catch (err) {
      setPwError(extractErrorMessage(err));
    }
  };

  const handleMfaEnroll = async (e) => {
    e.preventDefault();
    setMfaError('');
    setMfaInfo('');
    setRecoveryCodes([]);
    try {
      const res = await api.post('/auth/mfa/enroll', { password: mfaPassword });
      setPendingSecret(res.data);
      setMfaPassword('');
      setMfaInfo('Scan or enter the setup key in your authenticator app, then confirm with a 6-digit code.');
    } catch (err) {
      setMfaError(extractErrorMessage(err));
    }
  };

  const handleMfaConfirm = async (e) => {
    e.preventDefault();
    setMfaError('');
    setMfaInfo('');
    try {
      const res = await api.post('/auth/mfa/confirm', { code: mfaCode });
      setPendingSecret(null);
      setMfaCode('');
      setRecoveryCodes(res.data.recovery_codes || []);
      setMfaInfo('MFA enabled. Save these single-use recovery codes now — they will not be shown again.');
      loadMfaStatus();
    } catch (err) {
      setMfaError(extractErrorMessage(err));
    }
  };

  const handleMfaDisable = async (e) => {
    e.preventDefault();
    setMfaError('');
    setMfaInfo('');
    try {
      const res = await api.post('/auth/mfa/disable', { password: mfaPassword, code: mfaCode });
      if (res.data?.access_token && res.data?.user) {
        applySession(res.data.access_token, res.data.user);
      }
      setMfaPassword('');
      setMfaCode('');
      setRecoveryCodes([]);
      setMfaInfo('MFA disabled and previous sessions revoked.');
      loadMfaStatus();
    } catch (err) {
      setMfaError(extractErrorMessage(err));
    }
  };

  const handleRegenerateCodes = async (e) => {
    e.preventDefault();
    setMfaError('');
    setMfaInfo('');
    try {
      const res = await api.post('/auth/mfa/recovery-codes/regenerate', {
        password: regenPassword,
        code: regenCode,
      });
      setRegenPassword('');
      setRegenCode('');
      setRecoveryCodes(res.data.recovery_codes || []);
      setMfaInfo('New recovery codes generated. All previous recovery codes are now invalid.');
      loadMfaStatus();
    } catch (err) {
      setMfaError(extractErrorMessage(err));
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
            <p className="mt-1 text-slate-100">
              {demoMode ? 'Preview Only' : org?.name || `Org #${user?.organization_id ?? '-'}`}
            </p>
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
              <label htmlFor="settings-current-pw" className="block text-xs text-slate-300 mb-1">
                Current Password
              </label>
              <input
                id="settings-current-pw"
                type="password"
                autoComplete="current-password"
                required
                className="cyber-input"
                value={pwForm.current_password}
                onChange={(e) => setPwForm({ ...pwForm, current_password: e.target.value })}
              />
            </div>
            <div>
              <label htmlFor="settings-new-pw" className="block text-xs text-slate-300 mb-1">
                New Password (min 8 chars)
              </label>
              <input
                id="settings-new-pw"
                type="password"
                autoComplete="new-password"
                minLength={8}
                required
                className="cyber-input"
                value={pwForm.new_password}
                onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })}
              />
            </div>
            <button type="submit" className="cyber-btn-primary">
              Update Password
            </button>
          </form>
        </div>
      )}

      {!demoMode && (
        <div className="cyber-card p-5 space-y-3 text-sm">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold text-white">Multi-Factor Authentication (Optional TOTP)</h2>
            <span
              className={`text-xs font-mono px-2 py-0.5 rounded border ${
                mfaStatus.mfa_enabled
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-slate-800 border-slate-700 text-slate-300'
              }`}
            >
              {mfaStatus.mfa_enabled ? `ENABLED (${mfaStatus.recovery_codes_remaining} codes left)` : 'DISABLED'}
            </span>
          </div>
          <ErrorBanner message={mfaError} onDismiss={() => setMfaError('')} />
          {mfaInfo && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              {mfaInfo}
            </div>
          )}

          {recoveryCodes.length > 0 && (
            <div className="p-3 rounded-lg bg-black/50 border border-amber-500/40 space-y-2">
              <p className="text-xs font-semibold text-amber-300">Single-Use Recovery Codes (shown once):</p>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-xs text-slate-200">
                {recoveryCodes.map((c) => (
                  <code key={c} className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-center">
                    {c}
                  </code>
                ))}
              </div>
            </div>
          )}

          {!mfaStatus.mfa_enabled && !pendingSecret && (
            <form onSubmit={handleMfaEnroll} className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
              <div>
                <label htmlFor="mfa-enroll-pw" className="block text-xs text-slate-300 mb-1">
                  Confirm Password to Enroll MFA
                </label>
                <input
                  id="mfa-enroll-pw"
                  type="password"
                  autoComplete="current-password"
                  required
                  className="cyber-input"
                  value={mfaPassword}
                  onChange={(e) => setMfaPassword(e.target.value)}
                />
              </div>
              <button type="submit" className="cyber-btn-primary">
                Begin TOTP Enrollment
              </button>
            </form>
          )}

          {pendingSecret && (
            <form onSubmit={handleMfaConfirm} className="space-y-3">
              <div className="p-3 rounded-lg bg-black/50 border border-cyber-border text-xs space-y-1">
                <p className="text-slate-400">Setup Key (store in authenticator app — shown once):</p>
                <code className="text-cyan-300 font-mono break-all">{pendingSecret.secret}</code>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                <div>
                  <label htmlFor="mfa-confirm-code" className="block text-xs text-slate-300 mb-1">
                    6-Digit Authenticator Code
                  </label>
                  <input
                    id="mfa-confirm-code"
                    type="text"
                    autoComplete="one-time-code"
                    required
                    className="cyber-input font-mono"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="123456"
                  />
                </div>
                <button type="submit" className="cyber-btn-primary">
                  Confirm & Enable MFA
                </button>
              </div>
            </form>
          )}

          {mfaStatus.mfa_enabled && (
            <div className="space-y-4">
              <form onSubmit={handleRegenerateCodes} className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/30 space-y-3">
                <p className="text-xs text-amber-200">
                  <strong>Regenerate Recovery Codes:</strong> Generating new codes immediately invalidates all previous recovery codes.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                  <div>
                    <label htmlFor="mfa-regen-pw" className="block text-xs text-slate-300 mb-1">
                      Current Password
                    </label>
                    <input
                      id="mfa-regen-pw"
                      type="password"
                      autoComplete="current-password"
                      required
                      className="cyber-input"
                      value={regenPassword}
                      onChange={(e) => setRegenPassword(e.target.value)}
                    />
                  </div>
                  <div>
                    <label htmlFor="mfa-regen-code" className="block text-xs text-slate-300 mb-1">
                      Current 6-Digit TOTP Code
                    </label>
                    <input
                      id="mfa-regen-code"
                      type="text"
                      autoComplete="one-time-code"
                      required
                      className="cyber-input font-mono"
                      value={regenCode}
                      onChange={(e) => setRegenCode(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="cyber-btn-secondary">
                    Regenerate Codes
                  </button>
                </div>
              </form>

              <form onSubmit={handleMfaDisable} className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                <div>
                  <label htmlFor="mfa-disable-pw" className="block text-xs text-slate-300 mb-1">
                    Current Password
                  </label>
                  <input
                    id="mfa-disable-pw"
                    type="password"
                    autoComplete="current-password"
                    required
                    className="cyber-input"
                    value={mfaPassword}
                    onChange={(e) => setMfaPassword(e.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="mfa-disable-code" className="block text-xs text-slate-300 mb-1">
                    TOTP or Recovery Code
                  </label>
                  <input
                    id="mfa-disable-code"
                    type="text"
                    autoComplete="one-time-code"
                    required
                    className="cyber-input font-mono"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                  />
                </div>
                <button type="submit" className="cyber-btn-danger">
                  Disable MFA
                </button>
              </form>
            </div>
          )}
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
