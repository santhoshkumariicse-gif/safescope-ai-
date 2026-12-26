import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Building2, KeyRound, Lock, Mail, Shield, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage } from '../api/client';
import { ErrorBanner } from '../components/UI';

export default function Register() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState('new_org'); // new_org | invite
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [inviteToken, setInviteToken] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (mode === 'new_org' && organizationName.trim().length < 2) {
      setError('Organization name must be at least 2 characters long.');
      return;
    }
    if (mode === 'invite' && !inviteToken.trim()) {
      setError('Please enter your organization invitation token.');
      return;
    }
    setSubmitting(true);
    try {
      await register(fullName, email, password, {
        organizationName: mode === 'new_org' ? organizationName : '',
        inviteToken: mode === 'invite' ? inviteToken : '',
      });
      navigate('/');
    } catch (err) {
      setError(extractErrorMessage(err, 'Registration failed. Check backend connectivity.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-cyber-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md cyber-card p-8">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-12 h-12 rounded-2xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center mb-4">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <h1 className="text-2xl font-bold text-white">Create Account</h1>
          <p className="text-sm text-slate-400 mt-1">
            Create a new isolated organization or join one with an admin invitation token.
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2 mb-5 p-1 rounded-lg bg-cyber-surface border border-cyber-border text-xs">
          <button
            type="button"
            onClick={() => setMode('new_org')}
            className={`py-2 rounded-md font-medium transition ${
              mode === 'new_org' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            New Organization
          </button>
          <button
            type="button"
            onClick={() => setMode('invite')}
            className={`py-2 rounded-md font-medium transition ${
              mode === 'invite' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Have Invite Token
          </button>
        </div>

        <ErrorBanner message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="register-full-name" className="block text-xs font-medium text-slate-300 mb-1.5">
              Full Name
            </label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
              <input
                id="register-full-name"
                name="full_name"
                type="text"
                autoComplete="name"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Alex Security"
                className="cyber-input pl-10"
              />
            </div>
          </div>

          <div>
            <label htmlFor="register-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Email Address
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
              <input
                id="register-email"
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

          {mode === 'new_org' ? (
            <div>
              <label htmlFor="register-org-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                Organization Name
              </label>
              <div className="relative">
                <Building2 className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
                <input
                  id="register-org-name"
                  name="organization_name"
                  type="text"
                  autoComplete="organization"
                  required
                  minLength={2}
                  value={organizationName}
                  onChange={(e) => setOrganizationName(e.target.value)}
                  placeholder="Acme Security Team"
                  className="cyber-input pl-10"
                />
              </div>
            </div>
          ) : (
            <div>
              <label htmlFor="register-invite-token" className="block text-xs font-medium text-slate-300 mb-1.5">
                Invitation Token
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
                <input
                  id="register-invite-token"
                  name="invite_token"
                  type="text"
                  autoComplete="off"
                  required
                  value={inviteToken}
                  onChange={(e) => setInviteToken(e.target.value)}
                  placeholder="ssinv_..."
                  className="cyber-input pl-10 font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div>
            <label htmlFor="register-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password (min 8 characters)
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
              <input
                id="register-password"
                name="password"
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Strong password"
                className="cyber-input pl-10"
              />
            </div>
          </div>

          <button type="submit" disabled={submitting} className="w-full cyber-btn-primary py-2.5">
            {submitting ? 'Creating account...' : 'Register'}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-400">
          Already have an account?{' '}
          <Link to="/login" className="text-cyan-400 hover:text-cyan-300 font-medium">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
