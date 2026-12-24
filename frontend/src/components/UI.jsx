import React from 'react';
import { AlertTriangle, CheckCircle2, Clock, Info, ShieldAlert, XCircle } from 'lucide-react';

export function StatCard({ label, value, subtitle, icon: Icon, accent = 'cyan' }) {
  const accentMap = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    purple: 'text-violet-400 bg-violet-500/10 border-violet-500/20',
    blue: 'text-blue-400 bg-blue-500/10 border-blue-500/20',
  };

  return (
    <div className="cyber-card p-5 flex items-start justify-between gap-4 hover:border-slate-600 transition">
      <div className="min-w-0">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
        <p className="mt-2 text-3xl font-bold text-slate-50 tabular-nums">{value}</p>
        {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
      </div>
      {Icon && (
        <div className={`p-3 rounded-xl border ${accentMap[accent] || accentMap.cyan}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </div>
  );
}

export function SeverityBadge({ severity }) {
  const key = (severity || 'info').toLowerCase();
  const styles = {
    critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    low: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
    info: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border capitalize ${styles[key] || styles.info}`}>
      {key}
    </span>
  );
}

export function StatusBadge({ status }) {
  const key = (status || 'unknown').toLowerCase();
  const config = {
    completed: { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', icon: CheckCircle2 },
    running: { cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30', icon: Clock },
    queued: { cls: 'bg-blue-500/15 text-blue-300 border-blue-500/30', icon: Clock },
    failed: { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30', icon: XCircle },
    confirmed: { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30', icon: ShieldAlert },
    false_positive: { cls: 'bg-slate-500/15 text-slate-300 border-slate-500/30', icon: Info },
    unverified: { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30', icon: AlertTriangle },
    needs_review: { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30', icon: AlertTriangle },
    open: { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30', icon: ShieldAlert },
    fixed: { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', icon: CheckCircle2 },
    recurring: { cls: 'bg-orange-500/15 text-orange-300 border-orange-500/30', icon: AlertTriangle },
    reopened: { cls: 'bg-purple-500/15 text-purple-300 border-purple-500/30', icon: AlertTriangle },
    likely_valid: { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30', icon: ShieldAlert },
    needs_manual_review: { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30', icon: AlertTriangle },
    likely_false_positive: { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', icon: Info },
  };
  const item = config[key] || { cls: 'bg-slate-500/15 text-slate-300 border-slate-500/30', icon: Info };
  const Icon = item.icon;
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap px-2.5 py-0.5 rounded-full text-xs font-medium border ${item.cls}`}>
      <Icon className="w-3 h-3 shrink-0" />
      {key.replaceAll('_', ' ')}
    </span>
  );
}

export function ErrorBanner({ message, onDismiss }) {
  if (!message) return null;
  return (
    <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 flex items-start justify-between gap-3">
      <div className="flex items-start gap-2">
        <XCircle className="w-4 h-4 mt-0.5 shrink-0 text-rose-400" />
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-rose-300 hover:text-white text-xs font-semibold">
          Dismiss
        </button>
      )}
    </div>
  );
}

export function NoticeBanner({ title, message, tone = 'amber' }) {
  const styles =
    tone === 'cyan'
      ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-100'
      : 'border-amber-500/40 bg-amber-500/10 text-amber-100';
  return (
    <div className={`mb-5 rounded-xl border px-4 py-3 text-xs sm:text-sm ${styles}`}>
      {title && <p className="font-semibold mb-0.5">{title}</p>}
      <p className="opacity-90">{message}</p>
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="cyber-card p-10 text-center flex flex-col items-center justify-center gap-3">
      {Icon && (
        <div className="p-3 rounded-2xl bg-slate-800/80 border border-slate-700 text-slate-400">
          <Icon className="w-7 h-7" />
        </div>
      )}
      <h3 className="text-base font-semibold text-slate-100">{title}</h3>
      <p className="text-sm text-slate-400 max-w-md">{description}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Modal({ open, title, onClose, children }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="cyber-card w-full max-w-lg max-h-[90vh] overflow-y-auto p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">{title}</h2>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-sm px-2 py-1 rounded hover:bg-slate-800"
          >
            Close
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
