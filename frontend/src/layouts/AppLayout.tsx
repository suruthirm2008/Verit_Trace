import { useEffect, useState, type ReactNode } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import {
  Activity,
  ChevronRight,
  Clock,
  FolderKanban,
  FolderPlus,
  FolderSearch,
  GitMerge,
  HardDriveUpload,
  Layers,
  LayoutDashboard,
  Menu,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import { ConnectionBadge } from '../components/StatusBadge';

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/cases', label: 'Cases', icon: FolderKanban, end: true },
  { to: '/cases/new', label: 'Create Case', icon: FolderPlus },
  { to: '/evidence', label: 'Evidence Vault', icon: HardDriveUpload },
  { to: '/integrity', label: 'Evidence Integrity', icon: ShieldCheck },
  { to: '/logs', label: 'Log Processing', icon: Layers },
  { to: '/timeline', label: 'Incident Timeline', icon: Clock },
  { to: '/detections', label: 'Suspicious Activity', icon: ShieldAlert },
  { to: '/correlations', label: 'Event Correlation', icon: GitMerge },
  { to: '/explorer', label: 'Evidence Explorer', icon: FolderSearch },
  { to: '/activity', label: 'Activity Logs', icon: Activity },
  { to: '/team', label: 'Team / Users', icon: Users },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export interface BreadcrumbItem {
  label: string;
  to?: string;
}

interface AppLayoutProps {
  title: string;
  description?: string;
  breadcrumbs?: BreadcrumbItem[];
  actions?: ReactNode;
  children: ReactNode;
}

export function AppLayout({ title, description, breadcrumbs, actions, children }: AppLayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [healthState, setHealthState] = useState<'loading' | 'healthy' | 'offline'>('loading');
  const location = useLocation();

  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    let active = true;
    api
      .health()
      .then((res) => {
        if (active) setHealthState(res.status === 'healthy' ? 'healthy' : 'offline');
      })
      .catch(() => {
        if (active) setHealthState('offline');
      });
    return () => {
      active = false;
    };
  }, [location.pathname]);

  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/65 backdrop-blur-xs lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-navy-700 bg-navy-900 transition-transform duration-200 lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        aria-label="Sidebar"
      >
        <div className="flex h-16 items-center justify-between border-b border-navy-700 px-4">
          <Link to="/" className="flex items-center gap-2.5 text-slate-100 hover:text-cyan-200">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/35 bg-cyan-500/10 text-cyan-400">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <p className="truncate text-sm font-bold tracking-tight">EvidenceGround</p>
              <p className="truncate font-mono text-[10px] uppercase tracking-wider text-cyan-400/90">
                Forensics · Stage 0
              </p>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="Primary" className="flex-1 overflow-y-auto px-3 py-4">
          <ul className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                        isActive
                          ? 'border border-blue-500/35 bg-blue-500/15 text-blue-200'
                          : 'border border-transparent text-slate-300 hover:bg-navy-800 hover:text-slate-100'
                      }`
                    }
                  >
                    <Icon className="h-4.5 w-4.5 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </NavLink>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="border-t border-navy-700 p-4">
          <div className="rounded-lg border border-navy-700 bg-navy-950/70 p-3">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Platform Status
            </p>
            <div className="mt-2">
              {healthState === 'loading' && (
                <span className="text-xs text-slate-400">Checking API...</span>
              )}
              {healthState === 'healthy' && (
                <ConnectionBadge ok label="API & SQLite Online" />
              )}
              {healthState === 'offline' && (
                <ConnectionBadge ok={false} label="Backend Offline" />
              )}
            </div>
            <p className="mt-2.5 text-[11px] leading-relaxed text-slate-400">
              Foundation build · No auth or AI analysis enabled in Stage 0.
            </p>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-h-screen flex-col lg:pl-64">
        <header className="sticky top-0 z-20 flex min-h-16 items-center justify-between gap-4 border-b border-navy-700 bg-navy-900/95 px-4 py-3 backdrop-blur sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-navy-600 bg-navy-800 p-2 text-slate-200 hover:bg-navy-700 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="min-w-0">
              {breadcrumbs && breadcrumbs.length > 0 && (
                <nav aria-label="Breadcrumb" className="mb-0.5">
                  <ol className="flex flex-wrap items-center gap-1 text-xs text-slate-400">
                    {breadcrumbs.map((crumb, idx) => (
                      <li key={`${crumb.label}-${idx}`} className="inline-flex items-center gap-1">
                        {idx > 0 && <ChevronRight className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />}
                        {crumb.to ? (
                          <Link to={crumb.to} className="hover:text-cyan-300">
                            {crumb.label}
                          </Link>
                        ) : (
                          <span className="text-slate-300" aria-current="page">
                            {crumb.label}
                          </span>
                        )}
                      </li>
                    ))}
                  </ol>
                </nav>
              )}
              <h1 id="page-heading" tabIndex={-1} className="truncate text-xl font-semibold tracking-tight text-slate-100">
                {title}
              </h1>
            </div>
          </div>

          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2.5">{actions}</div>}
        </header>

        <main id="main-content" className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {description && (
            <p className="mb-6 max-w-3xl text-sm leading-relaxed text-slate-400">{description}</p>
          )}
          {children}
        </main>

        <footer className="border-t border-navy-800 bg-navy-900/50 px-4 py-3 text-xs text-slate-400 sm:px-6 lg:px-8">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
            <span>Evidence-Grounded AI Digital Forensics · Hackathon Comeback 2027</span>
            <span className="font-mono text-[11px] text-slate-500">
              Stage 0 Foundation · SHA-256 Integrity Check Only (Not Encryption)
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
