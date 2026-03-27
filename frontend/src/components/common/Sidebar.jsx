import { NavLink, useLocation } from 'react-router-dom'
import { useAuth } from '../../context/AuthContext'
import {
  LayoutDashboard, FolderOpen, Upload, Search, HardDrive,
  Wifi, Brain, FileText, Settings, Shield, ChevronRight,
  Activity, LogOut, User, Zap
} from 'lucide-react'
import clsx from 'clsx'

const navGroups = [
  {
    label: 'Overview',
    items: [
      { to: '/dashboard', icon: LayoutDashboard, label: 'Dashboard' },
      { to: '/cases', icon: FolderOpen, label: 'Cases' },
    ]
  },
  {
    label: 'Evidence',
    items: [
      { to: '/evidence', icon: Upload, label: 'Evidence Manager' },
      { to: '/analysis', icon: Search, label: 'File Analysis' },
    ]
  },
  {
    label: 'Forensics',
    items: [
      { to: '/recovery', icon: HardDrive, label: 'File Recovery' },
      { to: '/network', icon: Wifi, label: 'Network Forensics' },
      { to: '/memory', icon: Brain, label: 'Memory Forensics' },
    ]
  },
  {
    label: 'Reports',
    items: [
      { to: '/reports', icon: FileText, label: 'Reports' },
      { to: '/settings', icon: Settings, label: 'Settings' },
    ]
  },
]

const roleColors = {
  admin: 'text-red-400 bg-red-950/50 border-red-500/30',
  analyst: 'text-cyber-green bg-emerald-950/50 border-emerald-500/30',
  investigator: 'text-blue-400 bg-blue-950/50 border-blue-500/30',
  viewer: 'text-slate-400 bg-slate-900/50 border-slate-600/30',
}

export default function Sidebar({ collapsed, onToggle }) {
  const { user, logout } = useAuth()
  const location = useLocation()

  return (
    <aside
      className={clsx(
        'h-screen flex flex-col bg-cyber-900 border-r border-cyber-green/10 transition-all duration-300 flex-shrink-0',
        collapsed ? 'w-16' : 'w-60'
      )}
      style={{ boxShadow: '4px 0 30px rgba(0,230,118,0.05)' }}
    >
      {/* Logo */}
      <div className="flex items-center gap-3 px-4 py-5 border-b border-cyber-green/10">
        <div className="relative flex-shrink-0">
          <div className="w-8 h-8 rounded bg-gradient-to-br from-cyber-green to-cyber-blue flex items-center justify-center">
            <Shield size={16} className="text-cyber-950" />
          </div>
          <span className="absolute -top-0.5 -right-0.5 w-2 h-2 bg-cyber-green rounded-full animate-pulse" />
        </div>
        {!collapsed && (
          <div>
            <div className="font-display font-bold text-lg text-white tracking-wider leading-none">
              FORENSIX
            </div>
            <div className="text-[10px] text-slate-500 font-mono tracking-widest mt-0.5">
              DIGITAL FORENSICS
            </div>
          </div>
        )}
        <button
          onClick={onToggle}
          className="ml-auto text-slate-600 hover:text-slate-300 transition-colors"
        >
          <ChevronRight size={14} className={clsx('transition-transform', collapsed ? '' : 'rotate-180')} />
        </button>
      </div>

      {/* Status bar */}
      {!collapsed && (
        <div className="mx-3 mt-3 px-3 py-2 rounded bg-emerald-950/30 border border-emerald-500/20 flex items-center gap-2">
          <Activity size={11} className="text-cyber-green animate-pulse" />
          <span className="text-[10px] font-mono text-cyber-green">SYSTEM OPERATIONAL</span>
        </div>
      )}

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto py-4 px-2 space-y-5">
        {navGroups.map((group) => (
          <div key={group.label}>
            {!collapsed && (
              <p className="px-3 mb-1.5 text-[10px] font-mono font-semibold tracking-widest text-slate-600 uppercase">
                {group.label}
              </p>
            )}
            <div className="space-y-0.5">
              {group.items.map(({ to, icon: Icon, label }) => (
                <NavLink
                  key={to}
                  to={to}
                  className={({ isActive }) =>
                    clsx(
                      'sidebar-link',
                      isActive && 'active',
                      collapsed && 'justify-center px-2'
                    )
                  }
                  title={collapsed ? label : undefined}
                >
                  <Icon size={16} className="flex-shrink-0" />
                  {!collapsed && <span>{label}</span>}
                  {!collapsed && location.pathname === to && (
                    <Zap size={10} className="ml-auto text-cyber-green opacity-60" />
                  )}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* User profile */}
      <div className="border-t border-cyber-green/10 p-3">
        {!collapsed ? (
          <div className="space-y-2">
            <div className="flex items-center gap-2.5 px-2 py-2 rounded-lg bg-cyber-800/50">
              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyber-green/20 to-cyber-blue/20 border border-cyber-green/30 flex items-center justify-center flex-shrink-0">
                <User size={14} className="text-cyber-green" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="text-sm font-semibold text-slate-200 truncate leading-none">
                  {user?.full_name}
                </div>
                <div className={clsx(
                  'text-[10px] font-mono px-1.5 py-0.5 rounded border mt-1 inline-block',
                  roleColors[user?.role] || roleColors.viewer
                )}>
                  {user?.role?.toUpperCase()}
                </div>
              </div>
            </div>
            <button
              onClick={logout}
              className="w-full flex items-center gap-2 px-2 py-1.5 rounded text-xs text-slate-500 hover:text-red-400 hover:bg-red-950/30 transition-all"
            >
              <LogOut size={13} />
              <span>Sign Out</span>
            </button>
          </div>
        ) : (
          <button
            onClick={logout}
            className="w-full flex justify-center p-2 text-slate-600 hover:text-red-400 transition-colors"
            title="Sign Out"
          >
            <LogOut size={16} />
          </button>
        )}
      </div>
    </aside>
  )
}
