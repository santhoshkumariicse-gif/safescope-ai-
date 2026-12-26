import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, Lock, Mail, Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage } from '../api/client';
import { ErrorBanner } from '../components/UI';

export default function Login() {
  const { login, verifyMfa, enterDemoMode, demoModeAllowed, sessionExpired } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaChallenge, setMfaChallenge] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const result = await login(email, password);
      if (result?.mfa_required) {
        setMfaChallenge(result.mfa_challenge_token);
        return;
      }
      navigate('/');
    } catch (err) {
      setError(extractErrorMessage(err, 'Login failed. Verify backend is running on port 8000.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfaSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await verifyMfa(mfaChallenge, mfaCode);
      navigate('/');
    } catch (err) {
      setError(extractErrorMessage(err, 'Invalid or expired MFA code.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDemo = () => {
    enterDemoMode();
    navigate('/');
  };

  return (
    <div className="min-h-screen bg-cyber-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md cyber-card p-8">
        <div className="flex flex-col items-center text-center mb-8">
          <div className="w-12 h-12 rounded-2xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center mb-4">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <h1 className="text-2xl font-bold text-white">SafeScope AI</h1>
          <p className="text-sm text-slate-400 mt-1">
            Sign in to monitor authorized code & web applications
          </p>
        </div>

        {sessionExpired && !error && (
          <div className="mb-4 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            Your session expired or authentication is required. Please sign in to view live scan data.
          </div>
        )}

        <ErrorBanner message={error} onDismiss={() => setError('')} />

        {mfaChallenge ? (
          <form onSubmit={handleMfaSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-mfa-code" className="block text-xs font-medium text-slate-300 mb-1.5">
                Authenticator TOTP Code or Recovery Code
              </label>
              <input
                id="login-mfa-code"
                name="mfa_code"
                type="text"
                autoComplete="one-time-code"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456 or XXXX-XXXX"
                className="cyber-input font-mono text-center tracking-widest"
              />
            </div>
            <button type="submit" disabled={submitting} className="w-full cyber-btn-primary py-2.5">
              {submitting ? 'Verifying...' : 'Verify MFA Code'}
            </button>
            <button
              type="button"
              onClick={() => {
                setMfaChallenge('');
                setMfaCode('');
                setError('');
              }}
              className="w-full cyber-btn-secondary py-2"
            >
              Back to Sign In
            </button>
          </form>
        ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
              <input
                id="login-email"
                name="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.com"
                className="cyber-input pl-10"
              />
            </div>
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="cyber-input pl-10"
              />
            </div>
          </div>

          <button type="submit" disabled={submitting} className="w-full cyber-btn-primary py-2.5">
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>
        )}

        <div className="mt-5 pt-5 border-t border-cyber-border space-y-3">
          {demoModeAllowed && (
            <button onClick={handleDemo} className="w-full cyber-btn-secondary py-2.5">
              <Eye className="w-4 h-4 text-amber-300" />
              Explore UI Preview (Dev Only — Sample Data)
            </button>
          )}
          <p className="text-center text-xs text-slate-400">
            New to SafeScope AI?{' '}
            <Link to="/register" className="text-cyan-400 hover:text-cyan-300 font-medium">
              Create an account
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
