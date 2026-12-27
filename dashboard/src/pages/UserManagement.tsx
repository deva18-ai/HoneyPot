import React, { useEffect, useState } from 'react';
import { Search, UserPlus, Users } from 'lucide-react';
import { api } from '../services/api';
import type { User } from '../types';

export function UserManagement() {
  const [users, setUsers] = useState<User[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<User['role']>('viewer');

  const loadUsers = async () => {
    setLoading(true); setError('');
    try { const result = await api.getUsers({ search, page_size: 100 }); setUsers(result.items); }
    catch (err: any) { setError(err.response?.data?.detail || 'Unable to load users.'); }
    finally { setLoading(false); }
  };
  useEffect(() => { const timer = setTimeout(() => { void loadUsers(); }, 200); return () => clearTimeout(timer); }, [search]);

  const updateAccount = async (user: User, changes: Partial<Pick<User, 'role' | 'is_active'>>) => {
    if (changes.is_active === false && !window.confirm(`Disable ${user.full_name || user.username}?`)) return;
    setError(''); setNotice('');
    try { await api.updateUser(user.id, changes); setNotice('User account updated.'); await loadUsers(); }
    catch (err: any) { setError(err.response?.data?.detail || 'Unable to update account.'); }
  };
  const createAccount = async (event: React.FormEvent) => {
    event.preventDefault(); setError(''); setNotice('');
    try { await api.createUser({ username, full_name: fullName, email, password, role }); setNotice('User created.'); setUsername(''); setFullName(''); setEmail(''); setPassword(''); await loadUsers(); }
    catch (err: any) { setError(err.response?.data?.detail || 'Unable to create user.'); }
  };

  return (
    <div className="space-y-6">
      <header><h1 className="text-2xl font-bold text-gray-900 flex items-center gap-2"><Users aria-hidden="true" />User management</h1><p className="text-gray-500">Create accounts and manage roles and access.</p></header>
      {error && <p role="alert" className="rounded-lg bg-danger-50 p-3 text-danger-700">{error}</p>}
      {notice && <p role="status" className="rounded-lg bg-success-50 p-3 text-success-700">{notice}</p>}
      <section className="card p-5"><h2 className="text-lg font-semibold mb-4 flex items-center gap-2"><UserPlus size={18} />Create account</h2><form onSubmit={createAccount} className="grid sm:grid-cols-2 gap-4"><label><span className="label">Username</span><input className="input" required minLength={3} value={username} onChange={(e) => setUsername(e.target.value)} /></label><label><span className="label">Full name</span><input className="input" required minLength={2} value={fullName} onChange={(e) => setFullName(e.target.value)} /></label><label><span className="label">Email</span><input className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label><label><span className="label">Temporary password</span><input className="input" type="password" minLength={12} required value={password} onChange={(e) => setPassword(e.target.value)} /></label><label><span className="label">Role</span><select className="input" value={role} onChange={(e) => setRole(e.target.value as User['role'])}><option value="viewer">Viewer</option><option value="admin">Admin</option></select></label><div className="flex items-end"><button className="btn-primary" type="submit">Create user</button></div></form></section>
      <section className="card overflow-hidden"><div className="p-5 border-b border-gray-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"><h2 className="text-lg font-semibold">Accounts</h2><label className="relative"><span className="sr-only">Search users</span><Search size={17} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" /><input className="input pl-9" placeholder="Search name, username, email" value={search} onChange={(e) => setSearch(e.target.value)} /></label></div>{loading ? <p className="p-6 text-gray-500" role="status">Loading users…</p> : users.length === 0 ? <p className="p-6 text-gray-500">No accounts found.</p> : <div className="overflow-x-auto"><table className="min-w-full text-sm"><thead className="bg-gray-50 text-left text-gray-500"><tr><th className="px-5 py-3">User</th><th className="px-5 py-3">Role</th><th className="px-5 py-3">Status</th><th className="px-5 py-3">Registered</th><th className="px-5 py-3">Actions</th></tr></thead><tbody>{users.map((user) => <tr key={user.id} className="border-t border-gray-100"><td className="px-5 py-3"><span className="block font-medium">{user.full_name || user.username}</span><span className="text-gray-500">{user.email}</span></td><td className="px-5 py-3"><select aria-label={`Role for ${user.username}`} className="input py-1" value={user.role} onChange={(e) => void updateAccount(user, { role: e.target.value as User['role'] })}><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="viewer">Viewer</option></select></td><td className="px-5 py-3"><span className={user.is_active ? 'text-success-700' : 'text-gray-500'}>{user.is_active ? 'Active' : 'Disabled'}</span></td><td className="px-5 py-3">{user.created_at ? new Date(user.created_at).toLocaleDateString() : '—'}</td><td className="px-5 py-3"><button className="btn-secondary py-1.5" onClick={() => void updateAccount(user, { is_active: !user.is_active })}>{user.is_active ? 'Disable' : 'Enable'}</button></td></tr>)}</tbody></table></div>}</section>
    </div>
  );
}
