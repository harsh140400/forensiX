import { useState, useEffect, useCallback } from 'react'
import { Link } from 'react-router-dom'
import { casesAPI } from '../services/api'
import { Badge, Modal, StatCard, EmptyState, Spinner } from '../components/common/UI'
import { FolderOpen, Plus, Search, Filter, RefreshCw, Calendar, ChevronRight, AlertTriangle } from 'lucide-react'
import { format } from 'date-fns'
import toast from 'react-hot-toast'
import clsx from 'clsx'

const STATUSES = ['', 'open', 'in_progress', 'pending_review', 'closed', 'archived']
const PRIORITIES = ['', 'critical', 'high', 'medium', 'low']

const priorityColor = { critical: 'border-l-red-500', high: 'border-l-orange-500', medium: 'border-l-yellow-500', low: 'border-l-blue-500' }

export default function Cases() {
  const [cases, setCases] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pages, setPages] = useState(1)
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('')
  const [priority, setPriority] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState({ title: '', description: '', priority: 'medium', category: '', location: '', tags: '' })

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const { data } = await casesAPI.list({ page, page_size: 15, search, status, priority })
      setCases(data.cases)
      setTotal(data.total)
      setPages(data.pages)
    } catch (err) {
      toast.error('Failed to load cases')
    } finally {
      setLoading(false)
    }
  }, [page, search, status, priority])

  useEffect(() => { load() }, [load])

  const handleCreate = async (e) => {
    e.preventDefault()
    setCreating(true)
    try {
      await casesAPI.create(form)
      toast.success('Case created successfully')
      setCreateOpen(false)
      setForm({ title: '', description: '', priority: 'medium', category: '', location: '', tags: '' })
      load()
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to create case')
    } finally {
      setCreating(false)
    }
  }

  const set = (k) => (e) => setForm(p => ({ ...p, [k]: e.target.value }))

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-display font-bold text-xl text-white tracking-wider">CASE MANAGEMENT</h2>
          <p className="text-xs text-slate-500 font-mono mt-0.5">{total} total cases</p>
        </div>
        <button onClick={() => setCreateOpen(true)} className="cyber-button-primary flex items-center gap-2">
          <Plus size={15} />
          <span>New Case</span>
        </button>
      </div>

      {/* Filters */}
      <div className="cyber-card p-4 flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-48">
          <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />
          <input
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(1) }}
            className="cyber-input pl-9 py-1.5 text-xs"
            placeholder="Search cases, numbers, descriptions..."
          />
        </div>
        <select value={status} onChange={e => { setStatus(e.target.value); setPage(1) }}
          className="cyber-input py-1.5 text-xs w-40">
          {STATUSES.map(s => <option key={s} value={s}>{s ? s.replace('_', ' ').toUpperCase() : 'All Statuses'}</option>)}
        </select>
        <select value={priority} onChange={e => { setPriority(e.target.value); setPage(1) }}
          className="cyber-input py-1.5 text-xs w-36">
          {PRIORITIES.map(p => <option key={p} value={p}>{p ? p.toUpperCase() : 'All Priorities'}</option>)}
        </select>
        <button onClick={load} className="cyber-button-secondary py-1.5 px-3 flex items-center gap-1.5 text-xs">
          <RefreshCw size={12} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Cases list */}
      {loading ? (
        <div className="flex items-center justify-center h-48">
          <Spinner />
        </div>
      ) : cases.length === 0 ? (
        <EmptyState icon={FolderOpen} title="No cases found"
          message="Create your first investigation case to get started"
          action={<button onClick={() => setCreateOpen(true)} className="cyber-button-primary flex items-center gap-2"><Plus size={14} /><span>Create Case</span></button>} />
      ) : (
        <div className="space-y-2">
          {cases.map(c => (
            <Link key={c.id} to={`/cases/${c.id}`}
              className={clsx(
                'cyber-card p-4 flex items-center gap-4 border-l-2 hover:scale-[1.002] transition-all duration-150 block',
                priorityColor[c.priority] || 'border-l-slate-700'
              )}>
              <div className="w-10 h-10 rounded-lg bg-cyber-900 flex items-center justify-center flex-shrink-0">
                <FolderOpen size={16} className="text-slate-500" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-[10px] font-mono text-slate-600">{c.case_number}</span>
                  {c.evidence_count > 0 && (
                    <span className="text-[10px] font-mono text-cyber-blue bg-blue-950/30 px-1.5 py-0.5 rounded border border-blue-500/20">
                      {c.evidence_count} files
                    </span>
                  )}
                </div>
                <p className="text-sm font-semibold text-slate-200 truncate">{c.title}</p>
                {c.description && (
                  <p className="text-xs text-slate-600 mt-0.5 truncate">{c.description}</p>
                )}
              </div>
              <div className="flex flex-col items-end gap-2 flex-shrink-0">
                <div className="flex gap-1.5">
                  <Badge value={c.priority} />
                  <Badge value={c.status} />
                </div>
                <div className="flex items-center gap-1 text-[10px] text-slate-600 font-mono">
                  <Calendar size={10} />
                  <span>{c.created_at ? format(new Date(c.created_at), 'MMM dd, yyyy') : '—'}</span>
                </div>
              </div>
              <ChevronRight size={14} className="text-slate-700 flex-shrink-0" />
            </Link>
          ))}
        </div>
      )}

      {/* Pagination */}
      {pages > 1 && (
        <div className="flex items-center justify-center gap-2">
          <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
            className="cyber-button-secondary text-xs px-3 py-1.5 disabled:opacity-40">← Prev</button>
          <span className="text-xs font-mono text-slate-500">Page {page} / {pages}</span>
          <button onClick={() => setPage(p => Math.min(pages, p + 1))} disabled={page === pages}
            className="cyber-button-secondary text-xs px-3 py-1.5 disabled:opacity-40">Next →</button>
        </div>
      )}

      {/* Create case modal */}
      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="CREATE NEW CASE" size="lg"
        actions={<>
          <button onClick={() => setCreateOpen(false)} className="cyber-button-secondary text-sm">Cancel</button>
          <button onClick={handleCreate} disabled={creating} className="cyber-button-primary flex items-center gap-2 text-sm">
            {creating ? <><div className="w-3.5 h-3.5 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Creating...</span></> : <><Plus size={14} /><span>Create Case</span></>}
          </button>
        </>}>
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Case Title *</label>
            <input value={form.title} onChange={set('title')} className="cyber-input"
              placeholder="Brief descriptive title" required />
          </div>
          <div>
            <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Description</label>
            <textarea value={form.description} onChange={set('description')} className="cyber-input h-20 resize-none"
              placeholder="Detailed case description..." />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Priority</label>
              <select value={form.priority} onChange={set('priority')} className="cyber-input">
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Category</label>
              <input value={form.category} onChange={set('category')} className="cyber-input"
                placeholder="e.g., Data Breach, Malware" />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Location</label>
              <input value={form.location} onChange={set('location')} className="cyber-input"
                placeholder="Geographic location" />
            </div>
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Tags</label>
              <input value={form.tags} onChange={set('tags')} className="cyber-input"
                placeholder="ransomware, phishing, ..." />
            </div>
          </div>
        </form>
      </Modal>
    </div>
  )
}
