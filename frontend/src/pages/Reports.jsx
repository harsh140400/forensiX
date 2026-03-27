import { useState, useEffect } from 'react'
import { casesAPI, reportsAPI } from '../services/api'
import { Badge, Modal, Spinner, EmptyState } from '../components/common/UI'
import { FileText, Plus, Download, Trash2, RefreshCw, Eye } from 'lucide-react'
import { format } from 'date-fns'
import toast from 'react-hot-toast'

export default function Reports() {
  const [cases, setCases] = useState([])
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState({
    case_id: '', title: '', report_type: 'comprehensive',
    classification: 'Confidential', executive_summary: '',
    methodology: '', conclusions: '', recommendations: ''
  })

  const load = () => {
    setLoading(true)
    Promise.all([
      casesAPI.list({ page_size: 100 }),
      reportsAPI.list(),
    ]).then(([cRes, rRes]) => {
      setCases(cRes.data.cases)
      setReports(rRes.data)
    }).catch(console.error).finally(() => setLoading(false))
  }

  useEffect(() => { load() }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    if (!form.case_id) { toast.error('Please select a case'); return }
    setCreating(true)
    try {
      const { case_id, ...rest } = form
      await reportsAPI.generate(case_id, { ...rest, case_id: parseInt(case_id) })
      toast.success('Report generation started — PDF will be ready shortly')
      setCreateOpen(false)
      setTimeout(load, 3000)
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to generate report')
    } finally {
      setCreating(false)
    }
  }

  const handleDownload = async (report) => {
    try {
      const { data } = await reportsAPI.download(report.id)
      const url = URL.createObjectURL(new Blob([data]))
      const a = document.createElement('a')
      a.href = url
      a.download = `forensix_report_${report.id}.${report.file_format || 'pdf'}`
      a.click()
      URL.revokeObjectURL(url)
    } catch { toast.error('Download failed — report may still be generating') }
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this report?')) return
    try {
      await reportsAPI.delete(id)
      toast.success('Report deleted')
      setReports(prev => prev.filter(r => r.id !== id))
    } catch { toast.error('Failed to delete report') }
  }

  const set = (k) => (e) => setForm(p => ({ ...p, [k]: e.target.value }))

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-wider text-white font-display">FORENSIC REPORTS</h2>
          <p className="text-xs text-slate-500 font-mono mt-0.5">{reports.length} reports generated</p>
        </div>
        <div className="flex gap-2">
          <button onClick={load} className="cyber-button-secondary flex items-center gap-1.5 text-xs px-3 py-1.5">
            <RefreshCw size={12} /><span>Refresh</span>
          </button>
          <button onClick={() => setCreateOpen(true)} className="flex items-center gap-2 cyber-button-primary">
            <Plus size={15} /><span>Generate Report</span>
          </button>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center justify-center h-48"><Spinner /></div>
      ) : reports.length === 0 ? (
        <EmptyState icon={FileText} title="No reports generated"
          message="Generate professional PDF forensic reports for your cases"
          action={<button onClick={() => setCreateOpen(true)} className="flex items-center gap-2 text-sm cyber-button-primary"><Plus size={14} /><span>Generate First Report</span></button>} />
      ) : (
        <div className="space-y-2">
          {reports.map(r => (
            <div key={r.id} className="flex items-center gap-4 p-4 cyber-card">
              <div className="flex items-center justify-center flex-shrink-0 w-10 h-10 rounded bg-cyber-900">
                <FileText size={16} className="text-cyber-blue" />
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-sm font-semibold truncate text-slate-200">{r.title}</p>
                <div className="flex items-center gap-3 mt-1">
                  <span className="text-[10px] font-mono text-slate-600 uppercase">{r.classification}</span>
                  <span className="text-[10px] font-mono text-slate-600">{r.report_type}</span>
                  {r.file_size && <span className="text-[10px] font-mono text-slate-700">{(r.file_size / 1024).toFixed(0)} KB</span>}
                  <span className="text-[10px] font-mono text-slate-700">
                    {r.created_at ? format(new Date(r.created_at), 'MMM dd, yyyy HH:mm') : '—'}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-1.5 flex-shrink-0">
                {r.is_finalized ? <Badge value="completed" /> : <Badge value="pending" />}
                <button onClick={() => handleDownload(r)} disabled={!r.is_finalized}
                  className="p-1.5 text-slate-500 hover:text-cyber-green transition-colors disabled:opacity-30" title="Download">
                  <Download size={14} />
                </button>
                <button onClick={() => handleDelete(r.id)}
                  className="p-1.5 text-slate-500 hover:text-red-400 transition-colors" title="Delete">
                  <Trash2 size={14} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="GENERATE FORENSIC REPORT" size="xl"
        actions={<>
          <button onClick={() => setCreateOpen(false)} className="text-sm cyber-button-secondary">Cancel</button>
          <button onClick={handleCreate} disabled={creating} className="flex items-center gap-2 text-sm cyber-button-primary disabled:opacity-40">
            {creating ? <><div className="w-3.5 h-3.5 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Generating...</span></> : <><FileText size={14} /><span>Generate PDF</span></>}
          </button>
        </>}>
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Case *</label>
              <select value={form.case_id} onChange={set('case_id')} className="cyber-input" required>
                <option value="">— Select Case —</option>
                {cases.map(c => <option key={c.id} value={c.id}>{c.case_number} — {c.title.slice(0, 30)}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Classification</label>
              <select value={form.classification} onChange={set('classification')} className="cyber-input">
                <option>Public</option><option>Internal</option><option>Confidential</option><option>Secret</option><option>Top Secret</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Report Title</label>
            <input value={form.title} onChange={set('title')} className="cyber-input" placeholder="Digital Forensics Investigation Report" />
          </div>
          <div>
            <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Executive Summary</label>
            <textarea value={form.executive_summary} onChange={set('executive_summary')} className="h-20 resize-none cyber-input"
              placeholder="High-level summary of the investigation and key findings..." />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Conclusions</label>
              <textarea value={form.conclusions} onChange={set('conclusions')} className="h-20 resize-none cyber-input"
                placeholder="Forensic conclusions..." />
            </div>
            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Recommendations</label>
              <textarea value={form.recommendations} onChange={set('recommendations')} className="h-20 resize-none cyber-input"
                placeholder="Remediation recommendations..." />
            </div>
          </div>
        </form>
      </Modal>
    </div>
  )
}
