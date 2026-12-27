import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, Shield } from 'lucide-react';

export function ForgotPassword() {
  const [email, setEmail] = useState('');
  const [submitted, setSubmitted] = useState(false);
  return (
    <main className="min-h-screen flex items-center justify-center bg-gradient-to-br from-gray-50 to-gray-100 px-4">
      <section className="card w-full max-w-md p-8">
        <div className="text-center mb-7"><div className="inline-flex p-4 rounded-2xl bg-primary-600 mb-3"><Shield className="text-white" /></div><h1 className="text-2xl font-bold text-gray-900">Password recovery</h1></div>
        {submitted ? <p role="status" className="text-gray-700">HoneyTrap has no configured secure email recovery provider. Contact an administrator to reset your account.</p> : <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); setSubmitted(true); }}><div role="note" className="rounded-lg bg-amber-50 border border-amber-200 p-3 text-sm text-amber-900 flex gap-2"><AlertCircle className="w-5 h-5 shrink-0" />No recovery email is sent because delivery is not configured.</div><label className="block"><span className="label">Account email</span><input className="input" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} /></label><button className="btn-primary w-full py-3" type="submit">View recovery instructions</button></form>}
        <p className="mt-6 text-center text-sm"><Link className="text-primary-600 hover:underline" to="/login">Return to sign in</Link></p>
      </section>
    </main>
  );
}
