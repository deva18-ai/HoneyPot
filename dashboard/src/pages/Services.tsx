import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { 
  Server, Shield, AlertTriangle, Activity, 
  Settings, Loader2, ChevronUp, ChevronDown,
  ToggleLeft, ToggleRight, Wifi, WifiOff
} from 'lucide-react';
import { cn, formatRelativeTime, getRiskLevelBadge } from '../utils/helpers';
import type { PaginatedResponse } from '../types';

interface ServiceStatus {
  name: string;
  port: number;
  status: 'active' | 'inactive';
  events_24h: number;
  alerts_24h: number;
  connections: number;
}

export function Services() {
  const [services, setServices] = useState<ServiceStatus[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [sessionStats, liveStatus] = await Promise.all([
        api.getSessionStats(24),
        api.getServiceStatus(),
      ]);
      setStats(sessionStats);
      
      const serviceList: ServiceStatus[] = [
        { name: 'SSH', port: 2222, status: 'inactive', events_24h: 0, alerts_24h: 0, connections: 0 },
        { name: 'FTP', port: 2121, status: 'inactive', events_24h: 0, alerts_24h: 0, connections: 0 },
        { name: 'Telnet', port: 2323, status: 'inactive', events_24h: 0, alerts_24h: 0, connections: 0 },
        { name: 'Database', port: 9090, status: 'inactive', events_24h: 0, alerts_24h: 0, connections: 0 },
        { name: 'HTTP Honeypot', port: 8081, status: 'inactive', events_24h: 0, alerts_24h: 0, connections: 0 },
      ];

      liveStatus.items.forEach((live) => {
        const service = serviceList.find((item) => item.name === live.name);
        if (service) service.status = live.status;
      });
      
      if (sessionStats?.by_service) {
        serviceList.forEach(s => {
          const key = s.name === 'Database' ? 'DB' : s.name === 'HTTP Honeypot' ? 'HTTP' : s.name.toUpperCase();
          const stat = sessionStats.by_service[key] || sessionStats.by_service[s.name];
          if (stat) {
            s.events_24h = stat;
          }
        });
      }
      
      setServices(serviceList);
    } catch (err) {
      console.error('Failed to fetch services:', err);
      setError('Failed to fetch service status.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, []);

  const toggleService = async (service: ServiceStatus) => {
    if (service.name === 'HTTP Honeypot') {
      setError('The HTTP honeypot is not implemented by the local agent.');
      return;
    }
    try {
      setError(null);
      const serviceName = service.name === 'Database' ? 'database' : service.name.toLowerCase();
      await api.controlService(serviceName, service.status === 'active' ? 'stop' : 'start');
      await fetchData();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to control the honeypot service.');
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="w-8 h-8 animate-spin text-primary-600" />
      </div>
    );
  }

  const banners: Record<string, string> = {
    'SSH': 'SSH-2.0-OpenSSH_8.9-HoneyTrap',
    'FTP': '220 HoneyTrap FTP Service',
    'Telnet': 'Welcome to HoneyTrap Telnet',
    'Database': 'PostgreSQL 15.2 HoneyTrap Database',
    'HTTP Honeypot': 'Custom HTTP responses',
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Services</h1>
          <p className="text-gray-500">Manage and monitor honeypot services</p>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-danger-50 border border-danger-200 flex items-center justify-between text-danger-700">
          <span className="text-sm">{error}</span>
          <button onClick={fetchData} className="btn-secondary text-xs">Retry</button>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {services.map((service, index) => (
          <div key={service.name} className="card">
            <div className="card-body">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className={cn('w-12 h-12 rounded-xl flex items-center justify-center',
                    service.status === 'active' ? 'bg-success-100' : 'bg-gray-100'
                  )}>
                    <Server className={cn('w-6 h-6', service.status === 'active' ? 'text-success-600' : 'text-gray-400')} />
                  </div>
                  <div>
                    <h3 className="font-semibold text-lg">{service.name}</h3>
                    <p className="text-sm text-gray-500">Port {service.port}</p>
                  </div>
                </div>
                <button
                  onClick={() => toggleService(service)}
                  disabled={service.name === 'HTTP Honeypot'}
                  aria-label={`${service.status === 'active' ? 'Stop' : 'Start'} ${service.name}`}
                  className={cn('relative w-12 h-7 rounded-full transition-colors',
                    service.status === 'active' ? 'bg-success-500' : 'bg-gray-300',
                    service.name === 'HTTP Honeypot' && 'opacity-40 cursor-not-allowed'
                  )}
                  role="switch"
                  aria-checked={service.status === 'active'}
                >
                  <span className={cn('absolute top-0.5 w-6 h-6 rounded-full bg-white shadow-md transition-transform',
                    service.status === 'active' ? 'translate-x-5' : 'translate-x-0.5'
                  )} />
                </button>
              </div>

              <div className="grid grid-cols-3 gap-4 mb-4">
                <div className="text-center p-3 bg-gray-50 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900">{service.events_24h}</p>
                  <p className="text-xs text-gray-500">Events (24h)</p>
                </div>
                <div className="text-center p-3 bg-gray-50 rounded-lg">
                  <p className="text-2xl font-bold text-danger-600">{service.alerts_24h}</p>
                  <p className="text-xs text-gray-500">Alerts (24h)</p>
                </div>
                <div className="text-center p-3 bg-gray-50 rounded-lg">
                  <p className="text-2xl font-bold text-primary-600">{service.connections}</p>
                  <p className="text-xs text-gray-500">Active Connections</p>
                </div>
              </div>

              <div className="space-y-2 text-sm">
                <div className="flex justify-between">
                  <span className="text-gray-500">Status</span>
                  <span className={cn('font-medium', service.status === 'active' ? 'text-success-600' : 'text-gray-500')}>
                    {service.status === 'active' ? 'Running' : 'Stopped'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-500">Last Activity</span>
                  <span className="font-mono text-gray-900">
                    {service.events_24h > 0 ? 'Active' : 'No recent activity'}
                  </span>
                </div>
              </div>

              <div className="pt-4 border-t border-gray-200 flex gap-2">
                <button className="btn-secondary flex-1 text-sm">
                  <Settings className="w-4 h-4 mr-1" />
                  Configure
                </button>
                <button className="btn-ghost flex-1 text-sm" onClick={() => console.log('View logs:', service.name)}>
                  Logs
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="text-lg font-semibold text-gray-900">Service Configuration</h2>
        </div>
        <div className="card-body">
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Banner</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {services.map((svc, i) => (
                  <tr key={i}>
                    <td className="font-medium">{svc.name}</td>
                    <td className="font-mono">{svc.port}</td>
                    <td><span className="px-2 py-0.5 text-xs rounded bg-gray-100">TCP</span></td>
                    <td className="font-mono text-sm max-w-xs truncate">{banners[svc.name] || '-'}</td>
                    <td>
                      <span className={cn('px-2 py-0.5 text-xs rounded-full',
                        svc.status === 'active' ? 'bg-success-100 text-success-700' : 'bg-gray-100 text-gray-700'
                      )}>
                        {svc.status}
                      </span>
                    </td>
                    <td>
                      <button className="btn-ghost text-sm">Edit</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
