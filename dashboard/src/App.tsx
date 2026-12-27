import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/layout/Layout';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { ThreatOverview } from './pages/ThreatOverview';
import { Incidents } from './pages/Incidents';
import { Events } from './pages/Events';
import { Investigation } from './pages/Investigation';
import { IPAnalysis } from './pages/IPAnalysis';
import { Services } from './pages/Services';
import { Alerts } from './pages/Alerts';
import { MITRE } from './pages/MITRE';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';
import { Signup } from './pages/Signup';
import { ForgotPassword } from './pages/ForgotPassword';
import { Profile } from './pages/Profile';
import { UserManagement } from './pages/UserManagement';
import { useAuth } from './context/AuthContext';

export function ProtectedRoute({ children, roles }: { children: React.ReactNode; roles?: string[] }) {
  const { isAuthenticated, isLoading, user } = useAuth();

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="w-8 h-8 border-4 border-primary-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }
  if (roles && (!user || !roles.includes(user.role))) {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
}

function PublicRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="w-8 h-8 border-4 border-primary-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
      <Route path="/signup" element={<PublicRoute><Signup /></PublicRoute>} />
      <Route path="/forgot-password" element={<PublicRoute><ForgotPassword /></PublicRoute>} />
      
      <Route element={<ProtectedRoute><Layout /></ProtectedRoute>}>
        <Route path="/" element={<Dashboard />} />
        <Route path="/threat-overview" element={<ThreatOverview />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/incidents/:id" element={<Investigation />} />
        <Route path="/events" element={<Events />} />
        <Route path="/investigation" element={<ProtectedRoute roles={['admin', 'analyst']}><Investigation /></ProtectedRoute>} />
        <Route path="/ip-analysis" element={<ProtectedRoute roles={['admin', 'analyst']}><IPAnalysis /></ProtectedRoute>} />
        <Route path="/services" element={<ProtectedRoute roles={['admin']}><Services /></ProtectedRoute>} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/mitre" element={<MITRE />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<ProtectedRoute roles={['admin']}><Settings /></ProtectedRoute>} />
        <Route path="/users" element={<ProtectedRoute roles={['admin']}><UserManagement /></ProtectedRoute>} />
        <Route path="/profile" element={<Profile />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
