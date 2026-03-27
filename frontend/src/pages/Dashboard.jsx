import { useState, useEffect } from 'react'
import { casesAPI } from '../services/api'
import { StatCard } from '../components/common/UI'
import { Badge } from '../components/common/UI'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts'
import { FolderOpen, FileSearch, AlertTriangle, FileText, Activity, Zap, TrendingUp, Shield } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { Link } from 'react-router-dom'

const PIE_COLORS = ['#00e676', '#00b4ff', '#ff6d00', '#7c4dff', '#ff1744', '#ffd600']

const CustomTooltip = ({ active, payload, label }) => {
  if (active && payload?.length) {
    return (
      <div className="bg-cyber-800 border border-cyber-green/20 rounded-lg px-3 py-2 text-xs font-mono shadow-xl">
        {label && <p className="text-slate-400 mb-1">{label}</p>}
        {payload.map((p, i) => (
          <p key={i} style={{ color: p.color }}>{p.name}: {p.value}</p>
        ))}
      </div>
    )
  }
  return null
}

export default function Dashboard() {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    casesAPI.getDashboard()
      .then(r => setStats(r.data))
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [])

  if (loading) return (
    <div className="flex items-center justify-center h-64">
      <div className="text-center">
        <div className="w-10 h-10 border-2 border-cyber-green/20 border-t-cyber-green rounded-full animate-spin mx-auto mb-3" />
        <p className="text-xs text-slate-600 font-mono">Loading intelligence...</p>
      </div>
    </div>
  )

  const statusData = stats ? Object.entries(stats.status_distribution || {})
    .map(([name, value]) => ({ name: name.replace('_', ' ').toUpperCase(), value })) : []

  const evidenceTypeData = (stats?.evidence_type_distribution || []).slice(0, 6)

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Threat level banner */}
      {stats?.threat_level === 'HIGH' && (
        <div className="flex items-center gap-3 p-3 rounded-lg bg-red-950/40 border border-red-500/30">
          <AlertTriangle size={16} className="text-red-400 animate-pulse" />
          <span className="text-sm font-semibold text-red-400 font-mono">
            ELEVATED THREAT LEVEL — {stats.suspicious_findings} suspicious findings require review
          </span>
          <Link to="/analysis" className="ml-auto text-xs text-red-400 underline font-mono">Review Now →</Link>
        </div>
      )}

      {/* Top stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Cases" value={stats?.total_cases ?? '—'} icon={FolderOpen} color="blue"
          subtitle={`${stats?.open_cases ?? 0} open · ${stats?.in_progress_cases ?? 0} in progress`} />
        <StatCard label="Evidence Items" value={stats?.total_evidence ?? '—'} icon={FileSearch} color="green"
          subtitle="Files under analysis" />
        <StatCard label="Suspicious Findings" value={stats?.suspicious_findings ?? '—'} icon={AlertTriangle}
          color={stats?.suspicious_findings > 0 ? 'red' : 'green'} subtitle="Flagged for review" />
        <StatCard label="Reports Generated" value={stats?.reports_generated ?? 0} icon={FileText} color="purple"
          subtitle="Forensic documentation" />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Monthly trend */}
        <div className="lg:col-span-2 cyber-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <TrendingUp size={15} className="text-cyber-green" />
            <h3 className="text-sm font-semibold text-white font-display tracking-wider">CASE TREND — LAST 6 MONTHS</h3>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={stats?.monthly_trend || []}>
              <defs>
                <linearGradient id="caseGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00e676" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#00e676" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,230,118,0.08)" />
              <XAxis dataKey="month" tick={{ fill: '#475569', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#475569', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="cases" stroke="#00e676" strokeWidth={2}
                fill="url(#caseGrad)" name="Cases" dot={{ fill: '#00e676', r: 3 }} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Case status pie */}
        <div className="cyber-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <Activity size={15} className="text-cyber-green" />
            <h3 className="text-sm font-semibold text-white font-display tracking-wider">STATUS BREAKDOWN</h3>
          </div>
          <ResponsiveContainer width="100%" height={160}>
            <PieChart>
              <Pie data={statusData} cx="50%" cy="50%" outerRadius={65} innerRadius={35}
                dataKey="value" strokeWidth={2} stroke="#040b14">
                {statusData.map((_, i) => (
                  <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                ))}
              </Pie>
              <Tooltip content={<CustomTooltip />} />
            </PieChart>
          </ResponsiveContainer>
          <div className="grid grid-cols-2 gap-1 mt-2">
            {statusData.map((d, i) => (
              <div key={d.name} className="flex items-center gap-1.5 text-[10px] font-mono text-slate-500">
                <span className="w-2 h-2 rounded-full flex-shrink-0"
                  style={{ backgroundColor: PIE_COLORS[i % PIE_COLORS.length] }} />
                <span className="truncate">{d.name}</span>
                <span className="ml-auto" style={{ color: PIE_COLORS[i % PIE_COLORS.length] }}>{d.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Evidence types + Recent cases */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Evidence type bar chart */}
        <div className="cyber-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <FileSearch size={15} className="text-cyber-blue" />
            <h3 className="text-sm font-semibold text-white font-display tracking-wider">EVIDENCE BY TYPE</h3>
          </div>
          {evidenceTypeData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={evidenceTypeData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,230,118,0.08)" horizontal={false} />
                <XAxis type="number" tick={{ fill: '#475569', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="type" tick={{ fill: '#64748b', fontSize: 9, fontFamily: 'JetBrains Mono' }}
                  width={90} axisLine={false} tickLine={false}
                  tickFormatter={v => v.replace('_', ' ').toUpperCase().slice(0, 12)} />
                <Tooltip content={<CustomTooltip />} />
                <Bar dataKey="count" fill="#00b4ff" radius={[0, 3, 3, 0]} name="Count" />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex items-center justify-center h-40 text-slate-600 font-mono text-sm">
              No evidence uploaded yet
            </div>
          )}
        </div>

        {/* Recent cases */}
        <div className="cyber-card p-5">
          <div className="flex items-center justify-between mb-5">
            <div className="flex items-center gap-2">
              <Zap size={15} className="text-cyber-green" />
              <h3 className="text-sm font-semibold text-white font-display tracking-wider">RECENT CASES</h3>
            </div>
            <Link to="/cases" className="text-xs text-cyber-green font-mono hover:underline">View All →</Link>
          </div>
          <div className="space-y-2">
            {(stats?.recent_cases || []).length === 0 && (
              <p className="text-slate-600 font-mono text-sm text-center py-8">No cases yet</p>
            )}
            {(stats?.recent_cases || []).map(c => (
              <Link key={c.id} to={`/cases/${c.id}`}
                className="flex items-center gap-3 p-3 rounded-lg hover:bg-cyber-700/50 transition-colors border border-transparent hover:border-cyber-green/15">
                <div className="w-8 h-8 rounded bg-cyber-900 flex items-center justify-center flex-shrink-0">
                  <FolderOpen size={13} className="text-slate-500" />
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-semibold text-slate-200 truncate">{c.title}</p>
                  <p className="text-[10px] text-slate-600 font-mono">{c.case_number}</p>
                </div>
                <div className="flex flex-col items-end gap-1">
                  <Badge value={c.status} />
                  <Badge value={c.priority} />
                </div>
              </Link>
            ))}
          </div>
        </div>
      </div>

      {/* Priority distribution */}
      <div className="cyber-card p-5">
        <div className="flex items-center gap-2 mb-5">
          <Shield size={15} className="text-cyber-orange" />
          <h3 className="text-sm font-semibold text-white font-display tracking-wider">PRIORITY DISTRIBUTION</h3>
        </div>
        <div className="grid grid-cols-4 gap-4">
          {[
            { key: 'critical', label: 'Critical', color: '#ff1744' },
            { key: 'high', label: 'High', color: '#ff6d00' },
            { key: 'medium', label: 'Medium', color: '#ffd600' },
            { key: 'low', label: 'Low', color: '#00b4ff' },
          ].map(({ key, label, color }) => {
            const val = stats?.priority_distribution?.[key] ?? 0
            const total = stats?.total_cases || 1
            const pct = Math.round((val / total) * 100)
            return (
              <div key={key} className="text-center">
                <div className="text-2xl font-display font-bold mb-1" style={{ color }}>{val}</div>
                <div className="text-xs font-mono text-slate-500 mb-2">{label}</div>
                <div className="h-1 rounded-full bg-cyber-900 overflow-hidden">
                  <div className="h-full rounded-full transition-all duration-700"
                    style={{ width: `${pct}%`, backgroundColor: color }} />
                </div>
                <div className="text-[10px] font-mono mt-1" style={{ color }}>{pct}%</div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
