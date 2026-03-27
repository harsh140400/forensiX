import { useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import Sidebar from './Sidebar'
import { Bell, Search, Wifi, Clock } from 'lucide-react'
import { useAuth } from '../../context/AuthContext'
import { format } from 'date-fns'

const pageTitles = {
  '/dashboard': { title: 'Dashboard', subtitle: 'Overview & Statistics' },
  '/cases': { title: 'Case Management', subtitle: 'Active Investigations' },
  '/evidence': { title: 'Evidence Manager', subtitle: 'Digital Evidence Repository' },
  '/analysis': { title: 'File Analysis', subtitle: 'Forensic Analysis Suite' },
  '/recovery': { title: 'File Recovery', subtitle: 'Disk Image Analysis & File Carving' },
  '/network': { title: 'Network Forensics', subtitle: 'PCAP Analysis & Traffic Inspection' },
  '/memory': { title: 'Memory Forensics', subtitle: 'Volatile Memory Analysis' },
  '/reports': { title: 'Reports', subtitle: 'Forensic Report Generation' },
  '/settings': { title: 'Settings', subtitle: 'Platform Configuration' },
}

export default function Layout() {
  const [collapsed, setCollapsed] = useState(false)
  const { user } = useAuth()
  const location = useLocation()

  const pathKey = '/' + location.pathname.split('/')[1]
  const pageInfo = pageTitles[pathKey] || { title: 'ForensiX', subtitle: '' }

  return (
    <div className="flex h-screen overflow-hidden bg-cyber-950 grid-pattern">
      <Sidebar collapsed={collapsed} onToggle={() => setCollapsed(v => !v)} />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top bar */}
        <header className="h-14 flex items-center gap-4 px-6 border-b border-cyber-green/10 bg-cyber-900/40 backdrop-blur-sm flex-shrink-0">
          <div className="flex-1">
            <h1 className="font-display font-bold text-base text-white tracking-wider leading-none">
              {pageInfo.title}
            </h1>
            <p className="text-[11px] text-slate-500 mt-0.5 font-mono">{pageInfo.subtitle}</p>
          </div>

          <div className="flex items-center gap-3">
            {/* Clock */}
            <div className="hidden sm:flex items-center gap-1.5 text-[11px] text-slate-600 font-mono">
              <Clock size={11} />
              <span>{format(new Date(), 'HH:mm:ss')}</span>
            </div>

            {/* Connection status */}
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-950/40 border border-emerald-500/20">
              <Wifi size={11} className="text-cyber-green" />
              <span className="text-[10px] font-mono text-cyber-green">ONLINE</span>
            </div>

            {/* Notifications */}
            <button className="relative p-1.5 text-slate-500 hover:text-slate-200 transition-colors">
              <Bell size={16} />
              <span className="absolute top-0.5 right-0.5 w-1.5 h-1.5 bg-cyber-red rounded-full" />
            </button>
          </div>
        </header>

        {/* Page content */}
        <main className="flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
