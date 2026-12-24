import React, { useEffect, useState } from 'react';
import { Users as UsersIcon } from 'lucide-react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { EmptyState, ErrorBanner } from '../components/UI';

export default function Users() {
  const { demoMode, user } = useAuth();
  const [users, setUsers] = useState([]);
  const [error, setError] = useState('');

  const load = async () => {
    if (demoMode || user?.role !== 'admin') return;
    try {
      const res = await api.get('/users');
      setUsers(res.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [demoMode, user]);

  const changeRole = async (id, role) => {
    try {
      await api.patch(`/users/${id}/role`, { role });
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
      <div>
        <h1 className="text-2xl font-bold text-white">User & Role Management</h1>
        <p className="text-sm text-slate-400 mt-1">
          Assign least-privilege RBAC roles (`admin`, `analyst`, `viewer`).
        </p>
      </div>
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <div className="cyber-card overflow-hidden">
        <table className="w-full text-left text-xs sm:text-sm">
          <thead className="bg-cyber-surface text-slate-400 border-b border-cyber-border">
            <tr>
              <th className="py-3 px-4">Name</th>
              <th className="py-3 px-4">Email</th>
              <th className="py-3 px-4">Role</th>
              <th className="py-3 px-4">Status</th>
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
                <td className="py-3 px-4 text-xs text-emerald-300">
                  {u.is_active ? 'Active' : 'Disabled'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
