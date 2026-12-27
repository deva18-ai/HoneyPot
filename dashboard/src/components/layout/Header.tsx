import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Bell, Circle, LogOut, Menu, UserRound } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { api } from '../../services/api';
import { cn } from '../../utils/helpers';

interface HeaderProps {
  onMenuClick: () => void;
  isSidebarCollapsed: boolean;
}

export function Header({ onMenuClick, isSidebarCollapsed }: HeaderProps) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [agentStatus, setAgentStatus] = useState<'online' | 'offline' | 'error'>('offline');

  React.useEffect(() => {
    let mounted = true;
    const checkStatus = async () => {
      try {
        const res = await api.getServiceStatus();
        if (mounted) setAgentStatus(res.items?.some((item) => item.status === 'active') ? 'online' : 'offline');
      } catch {
        if (mounted) setAgentStatus('error');
      }
    };
    void checkStatus();
    const interval = setInterval(() => void checkStatus(), 30000);
    return () => { mounted = false; clearInterval(interval); };
  }, []);

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <header className={cn('fixed top-0 right-0 z-30 h-16 bg-white border-b border-gray-200 transition-all duration-300', isSidebarCollapsed ? 'left-16' : 'left-64')} role="banner">
      <div className="flex items-center justify-between h-full px-6">
        <div className="flex items-center gap-4">
          <button onClick={onMenuClick} className="lg:hidden p-2 rounded-lg text-gray-500 hover:bg-gray-100" aria-label="Toggle menu"><Menu className="w-6 h-6" /></button>
          <div className={cn('hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg', agentStatus === 'online' && 'bg-success-50', agentStatus === 'offline' && 'bg-gray-100', agentStatus === 'error' && 'bg-danger-50')}>
            <Circle className={cn('w-2 h-2 fill-current', agentStatus === 'online' && 'text-success-500', agentStatus === 'offline' && 'text-gray-400', agentStatus === 'error' && 'text-danger-500')} aria-hidden="true" />
            <span className="text-xs font-medium">{agentStatus === 'online' ? 'AGENT ONLINE' : agentStatus === 'offline' ? 'AGENT OFFLINE' : 'API DISCONNECTED'}</span>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <Bell className="w-5 h-5 text-gray-500" aria-label="Notifications" />
          <div className="hidden md:block w-px h-6 bg-gray-200" />
          <div className="relative group focus-within">
            <button className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-100" aria-label="Open user menu">
              <span className="hidden sm:block text-right"><span className="block text-sm font-medium text-gray-900">{user?.full_name || user?.username}</span><span className="block text-xs text-gray-500 capitalize">{user?.role}</span></span>
              <span className="w-8 h-8 rounded-full bg-primary-100 flex items-center justify-center"><UserRound className="w-5 h-5 text-primary-600" aria-hidden="true" /></span>
            </button>
            <div className="absolute right-0 top-full mt-1 w-52 rounded-lg border border-gray-200 bg-white shadow-lg py-1 opacity-0 invisible group-hover:opacity-100 group-hover:visible group-focus-within:opacity-100 group-focus-within:visible">
              <Link to="/profile" className="block px-4 py-2 text-sm text-gray-700 hover:bg-gray-50">Profile and password</Link>
              {user?.role === 'admin' && <Link to="/users" className="block px-4 py-2 text-sm text-gray-700 hover:bg-gray-50">User management</Link>}
              <button className="w-full px-4 py-2 text-left text-sm text-gray-700 hover:bg-gray-50" onClick={() => void handleLogout()}><LogOut className="w-4 h-4 inline mr-2" />Sign out</button>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
