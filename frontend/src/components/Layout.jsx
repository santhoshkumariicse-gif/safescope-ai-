import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  BrainCircuit,
  FileBarChart2,
  GitBranch,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  Shield,
  ShieldAlert,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { SAMPLE_LABEL } from '../data/sampleData';

const navItems = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/repositories', label: 'Repositories', icon: GitBranch },
  { to: '/websites', label: 'Website Monitoring', icon: Globe },
  { to: '/findings', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/scans', label: 'Scan History', icon: Activity },
  { to: '/ai-analysis', label: 'AI & Correlation', icon: BrainCircuit },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/users', label: 'Users & Roles', icon: Users, roles: ['admin'] },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Layout({ children }) {
  const { user, demoMode, demoModeAllowed, logout } = useAuth();
  const showDemo = Boolean(demoModeAllowed && demoMode);
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const visibleItems = navItems.filter(
    (item) => !item.roles || showDemo || item.roles.includes(user?.role)
  );

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen flex bg-cyber-bg text-slate-100">
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-cyber-surface border-r border-cyber-border flex flex-col transform transition-transform lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-cyber-border flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-tight text-white">SafeScope AI</p>
              <p className="text-[11px] text-cyan-400/90 font-medium">Security Monitor</p>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {visibleItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-cyber-border">
          <div className="mb-3 px-2">
            <p className="text-sm font-medium text-slate-100 truncate">{user?.full_name}</p>
            <p className="text-xs text-slate-400 truncate">{user?.email}</p>
            <span className="mt-1.5 inline-block px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider rounded bg-slate-800 border border-slate-700 text-cyan-300">
              {showDemo ? 'demo preview' : user?.role || 'viewer'}
            </span>
          </div>
          <button onClick={handleLogout} className="w-full cyber-btn-secondary">
            <LogOut className="w-4 h-4" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 lg:px-8 border-b border-cyber-border bg-cyber-surface/70 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-slate-800"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs text-slate-400 hidden sm:block">
              Authorized Security Testing & Explainable ML Prioritization
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`px-2.5 py-1 rounded-full text-xs font-medium border ${
                showDemo
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-200'
                  : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
              }`}
            >
              {showDemo ? 'UI Preview Mode (Dev Only)' : 'Live API Connected'}
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto">
          {showDemo && (
            <div className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200 font-medium">
              {SAMPLE_LABEL} — Sign in with a real backend account to view PostgreSQL/SQLite scan results.
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
