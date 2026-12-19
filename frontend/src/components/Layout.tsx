import { Outlet, Link, useLocation } from 'react-router-dom';
import { Shield, Scan, AlertTriangle, Network, FileText, Settings, LogOut, Bell, Wrench, Target, FileCheck, GitBranch, ClipboardList, Link2, Database, Cloud, Key, Lock, TrendingUp, FileCode, Menu, X } from 'lucide-react';
import { useState } from 'react';

const navigation = [
  { name: 'Dashboard', href: '/dashboard', icon: Shield },
  { name: 'Scanner', href: '/scanner', icon: Scan },
  { name: 'Findings', href: '/findings', icon: AlertTriangle },
  { name: 'Attack Graph', href: '/attack-graph', icon: Network },
  { name: 'Remediation', href: '/remediation', icon: Wrench },
  { name: 'Threat Model', href: '/threat-model', icon: Target },
  { name: 'Compliance', href: '/compliance', icon: FileCheck },
  { name: 'SBOM', href: '/sbom', icon: FileCode },
  { name: 'CI/CD', href: '/cicd', icon: GitBranch },
  { name: 'Audit Logs', href: '/audit', icon: ClipboardList },
  { name: 'Evidence', href: '/evidence', icon: Link2 },
  { name: 'Risk', href: '/risk', icon: TrendingUp },
  { name: 'Policies', href: '/policies', icon: Lock },
  { name: 'Cloud', href: '/cloud', icon: Cloud },
  { name: 'Secrets', href: '/secrets', icon: Key },
  { name: 'Supply Chain', href: '/supply-chain', icon: Database },
  { name: 'Reports', href: '/reports', icon: FileText },
  { name: 'Settings', href: '/settings', icon: Settings },
];

export default function Layout() {
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div className="flex h-screen bg-slate-950 overflow-hidden">
      {/* Sidebar */}
      <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} bg-slate-900 border-r border-slate-800 flex flex-col transition-all duration-300`}>
        {/* Logo */}
        <div className="p-4 border-b border-slate-800">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-blue-600 rounded-lg">
              <Shield className="h-6 w-6 text-white" />
            </div>
            {sidebarOpen && (
              <div>
                <div className="text-lg font-bold text-white">ARES</div>
                <div className="text-xs text-slate-400">Security Platform</div>
              </div>
            )}
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 p-2 space-y-1 overflow-y-auto">
          {navigation.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.href;
            return (
              <Link
                key={item.name}
                to={item.href}
                className={`flex items-center gap-3 px-3 py-2 rounded-lg transition-colors ${
                  isActive 
                    ? 'bg-blue-600 text-white' 
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon className="h-5 w-5 flex-shrink-0" />
                {sidebarOpen && <span className="text-sm font-medium">{item.name}</span>}
              </Link>
            );
          })}
        </nav>

        {/* Toggle Button */}
        <div className="p-4 border-t border-slate-800">
          <button
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-800 text-slate-300 hover:bg-slate-700 hover:text-white transition-colors"
          >
            {sidebarOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col overflow-hidden">
        {/* Header */}
        <header className="bg-slate-900 border-b border-slate-800 px-6 py-4">
          <div className="flex items-center justify-between">
            <h1 className="text-xl font-semibold text-white">
              {navigation.find(n => n.href === location.pathname)?.name || 'Dashboard'}
            </h1>
            <div className="flex items-center gap-4">
              <button className="relative p-2 text-slate-400 hover:text-white transition-colors">
                <Bell className="h-5 w-5" />
                <span className="absolute top-1 right-1 w-2 h-2 bg-red-500 rounded-full" />
              </button>
              <button className="flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 text-slate-300 hover:bg-slate-700 hover:text-white transition-colors">
                <LogOut className="h-4 w-4" />
                <span className="text-sm">Logout</span>
              </button>
            </div>
          </div>
        </header>

        {/* Content */}
        <div className="flex-1 overflow-auto p-6 bg-slate-950">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
