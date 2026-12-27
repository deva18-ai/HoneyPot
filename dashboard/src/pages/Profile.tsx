import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { api } from '../services/api';

export function Profile() {
  const { user, replaceUser, logout } = useAuth();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const saveProfile = async (event: React.FormEvent) => {
    event.preventDefault(); setError(''); setMessage(''); setBusy(true);
    try { replaceUser(await api.updateProfile({ full_name: fullName, email })); setMessage('Profile updated.'); }
    catch (err: any) { setError(err.response?.data?.detail || 'Unable to update profile.'); }
    finally { setBusy(false); }
  };
  const changePassword = async (event: React.FormEvent) => {
    event.preventDefault(); setError(''); setMessage('');
    if (newPassword !== confirmPassword) { setError('New passwords do not match.'); return; }
    setBusy(true);
    try { await api.changePassword(currentPassword, newPassword); await logout(); setMessage('Password changed. Sign in again to continue.'); setCurrentPassword(''); setNewPassword(''); setConfirmPassword(''); navigate('/login', { replace: true }); }
    catch (err: any) { setError(err.response?.data?.detail || 'Unable to change password.'); }
    finally { setBusy(false); }
  };
  return (
    <div className="max-w-3xl space-y-6">
      <header><h1 className="text-2xl font-bold text-gray-900">Profile</h1><p className="text-gray-500">Personal account details and password</p></header>
      {error && <p role="alert" className="rounded-lg bg-danger-50 p-3 text-danger-700">{error}</p>}
      {message && <p role="status" className="rounded-lg bg-success-50 p-3 text-success-700">{message}</p>}
      <section className="card p-6"><h2 className="text-lg font-semibold mb-4">Account information</h2><form className="space-y-4" onSubmit={saveProfile}><label className="block"><span className="label">Full name</span><input className="input" autoComplete="name" minLength={2} required value={fullName} onChange={(e) => setFullName(e.target.value)} /></label><label className="block"><span className="label">Email</span><input className="input" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label><div className="grid sm:grid-cols-2 gap-4 text-sm text-gray-600"><p>Role: <strong className="capitalize">{user?.role}</strong></p><p>Member since: {user?.created_at ? new Date(user.created_at).toLocaleDateString() : '—'}</p></div><button className="btn-primary" disabled={busy}>Save profile</button></form></section>
      <section className="card p-6"><h2 className="text-lg font-semibold mb-4">Change password</h2><form className="space-y-4" onSubmit={changePassword}><label className="block"><span className="label">Current password</span><input className="input" type="password" autoComplete="current-password" required value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} /></label><label className="block"><span className="label">New password</span><input className="input" type="password" autoComplete="new-password" minLength={12} required value={newPassword} onChange={(e) => setNewPassword(e.target.value)} /><span className="text-xs text-gray-500">At least 12 characters, with a letter and number.</span></label><label className="block"><span className="label">Confirm new password</span><input className="input" type="password" autoComplete="new-password" required value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} /></label><button className="btn-primary" disabled={busy}>Change password</button></form></section>
    </div>
  );
}

