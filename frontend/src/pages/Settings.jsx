import React, { useEffect, useState } from 'react';
import api from '../api/client';
import { useAuth } from '../context/AuthContext';

export default function Settings() {
  const { user, demoMode } = useAuth();
  const [health, setHealth] = useState(null);

  useEffect(() => {
    if (demoMode) return;
    api
      .get('/health')
      .then((res) => setHealth(res.data))
      .catch(() => setHealth({ status: 'unreachable' }));
  }, [demoMode]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Platform Settings & Diagnostics</h1>
        <p className="text-sm text-slate-400 mt-1">
          Secrets and tokens are managed strictly through server-side environment variables.
        </p>
      </div>

      <div className="cyber-card p-5 space-y-3 text-sm">
        <h2 className="font-semibold text-white">Account Profile</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
            <p className="text-slate-400">Name</p>
            <p className="mt-1 text-slate-100">{user?.full_name}</p>
          </div>
          <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
            <p className="text-slate-400">Role</p>
            <p className="mt-1 text-cyan-300 uppercase font-mono">{demoMode ? 'demo' : user?.role}</p>
          </div>
        </div>
      </div>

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
