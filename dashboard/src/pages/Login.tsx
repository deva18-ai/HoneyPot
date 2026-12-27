import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, Eye, EyeOff, Loader2, Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function Login() {
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const { login } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    setIsLoading(true);
    try {
      await login(identifier.trim(), password);
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to sign in. Check your details and try again.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleDemoSignIn = async () => {
    setError('');
    setIsLoading(true);
    setIdentifier('admin');
    setPassword('honeytrap-admin');
    try {
      await login('admin', 'honeytrap-admin');
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Demo sign in failed. Check backend database setup.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <main className="min-h-screen flex items-center justify-center bg-gradient-to-br from-gray-50 to-gray-100 px-4 py-8">
      <section className="card w-full max-w-md p-8" aria-labelledby="login-title">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-primary-600 mb-4">
            <Shield className="w-8 h-8 text-white" aria-hidden="true" />
          </div>
          <h1 id="login-title" className="text-2xl font-bold text-gray-900">HoneyTrap SOC</h1>
          <p className="text-gray-500 mt-1">Sign in to your security workspace</p>
        </div>
        {error && <div role="alert" className="mb-5 p-3 rounded-lg bg-danger-50 border border-danger-200 flex gap-2 text-danger-700"><AlertCircle className="w-5 h-5 shrink-0" /><span>{error}</span></div>}
        <form onSubmit={handleSubmit} className="space-y-5">
          <div>
            <label htmlFor="identifier" className="label">Email or username</label>
            <input id="identifier" type="text" value={identifier} onChange={(e) => setIdentifier(e.target.value)} className="input" autoComplete="username" required disabled={isLoading} />
          </div>
          <div>
            <div className="flex justify-between items-center"><label htmlFor="password" className="label">Password</label><Link className="text-sm text-primary-600 hover:underline" to="/forgot-password">Forgot password?</Link></div>
            <div className="relative">
              <input id="password" type={showPassword ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} className="input pr-11" autoComplete="current-password" required disabled={isLoading} />
              <button type="button" onClick={() => setShowPassword((visible) => !visible)} className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500" aria-label={showPassword ? 'Hide password' : 'Show password'}>{showPassword ? <EyeOff size={18} /> : <Eye size={18} />}</button>
            </div>
          </div>
          <button type="submit" className="btn-primary w-full py-3" disabled={isLoading}>
            {isLoading ? <span className="flex justify-center items-center gap-2"><Loader2 className="w-5 h-5 animate-spin" /> Signing in…</span> : 'Sign in'}
          </button>
          <button type="button" onClick={handleDemoSignIn} className="btn-secondary w-full py-2.5" disabled={isLoading}>
            Demo Sign In (admin)
          </button>
        </form>
        {import.meta.env.DEV && import.meta.env.VITE_SHOW_DEMO_HINTS === 'true' && <p className="mt-5 rounded-lg bg-gray-50 border border-gray-200 p-3 text-sm text-gray-600">Configured local demo accounts may be available. Ask the administrator for the credentials.</p>}
        <p className="mt-6 text-center text-sm text-gray-600">New to HoneyTrap? <Link className="font-medium text-primary-600 hover:underline" to="/signup">Create an account</Link></p>
        <p className="mt-6 text-center text-xs text-gray-500">Local defensive monitoring workspace</p>
      </section>
    </main>
  );
}
