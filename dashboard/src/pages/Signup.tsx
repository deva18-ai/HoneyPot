import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Eye, EyeOff, Loader2, Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function Signup() {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [terms, setTerms] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const { register } = useAuth();
  const navigate = useNavigate();

  const strength = useMemo(() => {
    let score = 0;
    if (password.length >= 12) score++;
    if (/[A-Za-z]/.test(password) && /\d/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    if (password.length >= 16) score++;
    return score;
  }, [password]);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    if (password !== confirmPassword) { setError('Passwords do not match.'); return; }
    if (password.length < 12 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      setError('Use at least 12 characters with a letter and a number.');
      return;
    }
    if (!terms) { setError('Accept the terms to create your account.'); return; }
    setIsLoading(true);
    try {
      await register(fullName.trim(), email.trim(), password, terms);
      setSuccess(true);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to create your account. Try again.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <main className="min-h-screen flex items-center justify-center bg-gradient-to-br from-gray-50 to-gray-100 px-4 py-8">
      <section className="card w-full max-w-lg p-8" aria-labelledby="signup-title">
        <div className="text-center mb-7">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-primary-600 mb-3"><Shield className="w-7 h-7 text-white" aria-hidden="true" /></div>
          <h1 id="signup-title" className="text-2xl font-bold text-gray-900">{success ? 'Account created' : 'Create your account'}</h1>
          <p className="text-gray-500 mt-1">{success ? 'Your account is ready. Sign in to continue.' : 'New accounts start with read-only Viewer access.'}</p>
        </div>
        {success ? (
          <div className="text-center space-y-5">
            <CheckCircle2 className="w-12 h-12 text-success-600 mx-auto" aria-hidden="true" />
            <Link className="btn-primary inline-flex justify-center w-full py-3" to="/login">Continue to sign in</Link>
          </div>
        ) : (
          <>
            {error && <div role="alert" className="mb-5 p-3 rounded-lg bg-danger-50 border border-danger-200 flex gap-2 text-danger-700"><AlertCircle className="w-5 h-5 shrink-0" /><span>{error}</span></div>}
            <form onSubmit={handleSubmit} className="space-y-4">
              <div><label htmlFor="fullName" className="label">Full name</label><input id="fullName" className="input" value={fullName} onChange={(e) => setFullName(e.target.value)} autoComplete="name" minLength={2} required disabled={isLoading} /></div>
              <div><label htmlFor="email" className="label">Email</label><input id="email" type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required disabled={isLoading} /></div>
              <div>
                <label htmlFor="password" className="label">Password</label>
                <div className="relative"><input id="password" type={showPassword ? 'text' : 'password'} className="input pr-11" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required disabled={isLoading} /><button type="button" aria-label={showPassword ? 'Hide password' : 'Show password'} onClick={() => setShowPassword((value) => !value)} className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500">{showPassword ? <EyeOff size={18} /> : <Eye size={18} />}</button></div>
                <div className="mt-2" aria-live="polite"><div className="flex gap-1" aria-label={`Password strength ${strength} of 4`}>{[1,2,3,4].map((step) => <span key={step} className={`h-1.5 flex-1 rounded ${strength >= step ? 'bg-success-500' : 'bg-gray-200'}`} />)}</div><p className="text-xs text-gray-500 mt-1">At least 12 characters, including a letter and a number.</p></div>
              </div>
              <div><label htmlFor="confirmPassword" className="label">Confirm password</label><input id="confirmPassword" type="password" className="input" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" required disabled={isLoading} /></div>
              <label className="flex items-start gap-2 text-sm text-gray-600"><input type="checkbox" checked={terms} onChange={(e) => setTerms(e.target.checked)} required disabled={isLoading} className="mt-1" /><span>I accept the terms for using this local defensive monitoring service.</span></label>
              <button type="submit" className="btn-primary w-full py-3" disabled={isLoading}>{isLoading ? <span className="flex justify-center gap-2 items-center"><Loader2 className="w-5 h-5 animate-spin" /> Creating account…</span> : 'Create account'}</button>
            </form>
            <p className="mt-5 text-center text-sm text-gray-600">Already registered? <Link className="font-medium text-primary-600 hover:underline" to="/login">Sign in</Link></p>
          </>
        )}
      </section>
    </main>
  );
}
