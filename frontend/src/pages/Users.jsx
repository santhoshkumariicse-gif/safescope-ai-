import React, { useEffect, useState } from 'react';
import { Plus, Users as UsersIcon } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { EmptyState, ErrorBanner, Modal } from '../components/UI';

export default function Users() {
  const { demoMode, user } = useAuth();
  const [users, setUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [openCreate, setOpenCreate] = useState(false);
  const [newUser, setNewUser] = useState({ full_name: '', email: '', password: '', role: 'analyst' });

  const load = async () => {
    if (demoMode || user?.role !== 'admin') return;
    try {
      const [uRes, aRes] = await Promise.all([
        api.get('/users'),
        api.get('/users/audit-logs?limit=25'),
      ]);
      setUsers(uRes.data);
      setAuditLogs(aRes.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode, user]);

  const changeRole = async (id, role) => {
    setError('');
    try {
      await api.patch(`/users/${id}/role`, { role });
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const toggleActive = async (target) => {
    setError('');
    try {
      await api.patch(`/users/${target.id}/status`, { is_active: !target.is_active });
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  const handleCreateUser = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    try {
      await api.post('/users', newUser);
      setOpenCreate(false);
      setNewUser({ full_name: '', email: '', password: '', role: 'analyst' });
      setInfo('Organization user created.');
      load();
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  if (demoMode || user?.role !== 'admin') {
    return (
      <EmptyState
        icon={UsersIcon}
        title="Administrator Access Required"
        description="Only accounts with the admin role can manage users and RBAC permissions."
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">User & Role Management</h1>
          <p className="text-sm text-slate-400 mt-1">
            Assign least-privilege RBAC roles (`admin`, `analyst`, `viewer`) strictly inside your organization.
          </p>
        </div>
        <button onClick={() => setOpenCreate(true)} className="cyber-btn-primary">
          <Plus className="w-4 h-4" />
          Add User
        </button>
      </div>
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      {info && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {info}
        </div>
      )}
      <div className="cyber-card overflow-x-auto">
        <table className="w-full text-left text-xs sm:text-sm">
          <thead className="bg-cyber-surface text-slate-400 border-b border-cyber-border">
            <tr>
              <th className="py-3 px-4">Name</th>
              <th className="py-3 px-4">Email</th>
              <th className="py-3 px-4">Role</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-cyber-border/60">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="py-3 px-4 text-white font-medium">{u.full_name}</td>
                <td className="py-3 px-4 text-slate-300">{u.email}</td>
                <td className="py-3 px-4">
                  <label htmlFor={`user-role-${u.id}`} className="sr-only">
                    Role for {u.email}
                  </label>
                  <select
                    id={`user-role-${u.id}`}
                    name={`role-${u.id}`}
                    className="cyber-input py-1.5 w-36"
                    value={u.role}
                    onChange={(e) => changeRole(u.id, e.target.value)}
                  >
                    <option value="admin">admin</option>
                    <option value="analyst">analyst</option>
                    <option value="viewer">viewer</option>
                  </select>
                </td>
                <td className={`py-3 px-4 text-xs ${u.is_active ? 'text-emerald-300' : 'text-rose-300'}`}>
                  {u.is_active ? 'Active' : 'Disabled'}
                </td>
                <td className="py-3 px-4">
                  <button
                    onClick={() => toggleActive(u)}
                    className="text-xs text-cyan-400 hover:text-cyan-300 font-semibold"
                  >
                    {u.is_active ? 'Disable' : 'Enable'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="cyber-card p-5 space-y-3">
        <h2 className="text-sm font-semibold text-white">Recent Organization Audit Logs</h2>
        {auditLogs.length === 0 ? (
          <p className="text-xs text-slate-500">No audit logs recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-cyber-border">
                <tr>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2 pr-4">Resource</th>
                  <th className="py-2 pr-4">Details</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/60 text-slate-300">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-4 font-mono text-cyan-400">{log.action}</td>
                    <td className="py-2 pr-4 font-mono">{log.resource}</td>
                    <td className="py-2 pr-4">{log.details || '-'}</td>
                    <td className="py-2 text-slate-500">{new Date(log.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Modal open={openCreate} title="Add Organization User" onClose={() => setOpenCreate(false)}>
        <form onSubmit={handleCreateUser} className="space-y-4">
          <div>
            <label htmlFor="new-user-name" className="block text-xs text-slate-300 mb-1">Full Name</label>
            <input
              id="new-user-name"
              required
              minLength={2}
              className="cyber-input"
              value={newUser.full_name}
              onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
            />
          </div>
          <div>
            <label htmlFor="new-user-email" className="block text-xs text-slate-300 mb-1">Email</label>
            <input
              id="new-user-email"
              required
              type="email"
              className="cyber-input"
              value={newUser.email}
              onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
            />
          </div>
          <div>
            <label htmlFor="new-user-password" className="block text-xs text-slate-300 mb-1">Temporary Password (min 8 chars)</label>
            <input
              id="new-user-password"
              required
              minLength={8}
              type="password"
              className="cyber-input"
              value={newUser.password}
              onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
            />
          </div>
          <div>
            <label htmlFor="new-user-role" className="block text-xs text-slate-300 mb-1">Role</label>
            <select
              id="new-user-role"
              className="cyber-input"
              value={newUser.role}
              onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
            >
              <option value="analyst">analyst</option>
              <option value="viewer">viewer</option>
              <option value="admin">admin</option>
            </select>
          </div>
          <button type="submit" className="w-full cyber-btn-primary">Create User</button>
        </form>
      </Modal>
    </div>
  );
}
