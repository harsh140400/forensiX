// ─── FILE RECOVERY PAGE ──────────────────────────────────────────────────────
import { useState, useEffect } from 'react'
import { casesAPI, recoveryAPI } from '../services/api'
import { Badge, Spinner, EmptyState, Alert } from '../components/common/UI'
import { HardDrive, Play, FileText, Clock, BarChart2, RefreshCw } from 'lucide-react'
import toast from 'react-hot-toast'

export default function Recovery() {
  const [cases, setCases] = useState([])
  const [selectedCase, setSelectedCase] = useState('')
  const [evidence, setEvidence] = useState([])
  const [selectedEvidence, setSelectedEvidence] = useState('')
  const [results, setResults] = useState([])
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState({})

  useEffect(() => {
    casesAPI.list({ page_size: 100 }).then(r => setCases(r.data.cases)).catch(console.error)
  }, [])

  useEffect(() => {
    if (!selectedCase) return
    casesAPI.getEvidence(selectedCase).then(r => setEvidence(r.data.evidence || [])).catch(console.error)
  }, [selectedCase])

  useEffect(() => {
    if (!selectedEvidence) return
    setLoading(true)
    recoveryAPI.getResults(selectedEvidence)
      .then(r => setResults(r.data.recovery_analyses || []))
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [selectedEvidence])

  const runOp = async (op, label) => {
    if (!selectedEvidence) return
    setRunning(p => ({ ...p, [op]: true }))
    try {
      if (op === 'carve') await recoveryAPI.carveFiles(selectedEvidence)
      else if (op === 'filesystem') await recoveryAPI.analyzeFilesystem(selectedEvidence)
      else if (op === 'timeline') await recoveryAPI.reconstructTimeline(selectedEvidence)
      toast.success(`${label} started — results will appear shortly`)
      setTimeout(() => {
        recoveryAPI.getResults(selectedEvidence).then(r => setResults(r.data.recovery_analyses || []))
      }, 3000)
    } catch {
      toast.error(`Failed to start ${label}`)
    } finally {
      setRunning(p => ({ ...p, [op]: false }))
    }
  }

  return (
    <div className="space-y-5 animate-fade-in">
      <div>
        <h2 className="font-display font-bold text-xl text-white tracking-wider">FILE RECOVERY</h2>
        <p className="text-xs text-slate-500 font-mono mt-0.5">Disk image analysis and file carving</p>
      </div>

      <div className="cyber-card p-4 flex flex-wrap gap-3 items-center">
        <select value={selectedCase} onChange={e => { setSelectedCase(e.target.value); setSelectedEvidence('') }}
          className="cyber-input text-xs max-w-xs">
          <option value="">— Select Case —</option>
          {cases.map(c => <option key={c.id} value={c.id}>{c.case_number} — {c.title.slice(0, 30)}</option>)}
        </select>
        {selectedCase && (
          <select value={selectedEvidence} onChange={e => setSelectedEvidence(e.target.value)} className="cyber-input text-xs max-w-xs">
            <option value="">— Select Evidence —</option>
            {evidence.map(ev => <option key={ev.id} value={ev.id}>{ev.filename.slice(0, 35)}</option>)}
          </select>
        )}
      </div>

      {selectedEvidence && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {[
            { op: 'carve', label: 'File Carving', desc: 'Signature-based recovery of deleted files', icon: FileText, color: 'text-cyber-green' },
            { op: 'filesystem', label: 'Filesystem Analysis', desc: 'Analyze directory structure and metadata', icon: HardDrive, color: 'text-cyber-blue' },
            { op: 'timeline', label: 'Timeline Reconstruction', desc: 'Rebuild MAC time activity timeline', icon: Clock, color: 'text-cyber-orange' },
          ].map(({ op, label, desc, icon: Icon, color }) => (
            <div key={op} className="cyber-card p-5 flex flex-col gap-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-lg bg-cyber-900"><Icon size={18} className={color} /></div>
                <div>
                  <p className="text-sm font-semibold text-white">{label}</p>
                  <p className="text-xs text-slate-600 font-mono mt-0.5">{desc}</p>
                </div>
              </div>
              <button
                onClick={() => runOp(op, label)}
                disabled={running[op]}
                className="cyber-button-secondary flex items-center justify-center gap-2 text-xs mt-auto disabled:opacity-40">
                {running[op]
                  ? <><div className="w-3.5 h-3.5 border border-cyber-green/30 border-t-cyber-green rounded-full animate-spin" /><span>Running...</span></>
                  : <><Play size={12} /><span>Start {label}</span></>}
              </button>
            </div>
          ))}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center h-48"><Spinner /></div>
      ) : !selectedEvidence ? (
        <EmptyState icon={HardDrive} title="Select evidence" message="Choose a disk image or memory dump to analyze" />
      ) : results.length === 0 ? (
        <EmptyState icon={Play} title="No recovery results yet" message="Run recovery operations above to get started" />
      ) : (
        <div className="space-y-4">
          {results.map(r => (
            <div key={r.id} className="cyber-card p-5">
              <div className="flex items-center gap-3 mb-4">
                <Badge value={r.type?.split('.').pop()} />
                <span className="text-sm font-semibold text-white">{r.type?.replace(/_/g, ' ').toUpperCase()}</span>
                <Badge value={r.status} />
                <span className="ml-auto text-xs text-slate-600 font-mono">{r.created_at ? new Date(r.created_at).toLocaleString() : ''}</span>
              </div>
              {r.summary && <p className="text-sm text-slate-400 font-mono mb-3">{r.summary}</p>}
              {r.data && (
                <div className="space-y-3">
                  {r.data.recovered_count !== undefined && (
                    <div className="grid grid-cols-3 gap-3">
                      {[
                        ['Files Recovered', r.data.recovered_count],
                        ['Total Size', r.data.total_size_recovered_human || '—'],
                        ['Duration', `${r.data.duration_seconds?.toFixed(1) || 0}s`],
                      ].map(([k, v]) => (
                        <div key={k} className="bg-cyber-900/50 rounded p-3 text-center">
                          <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider">{k}</p>
                          <p className="text-lg font-display font-bold text-cyber-green mt-1">{v}</p>
                        </div>
                      ))}
                    </div>
                  )}
                  {r.data.type_summary && (
                    <div>
                      <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">Files by Type</p>
                      <div className="flex flex-wrap gap-2">
                        {Object.entries(r.data.type_summary).map(([ext, cnt]) => (
                          <span key={ext} className="badge-blue text-[10px]">{ext.toUpperCase()}: {cnt}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {r.data.recovered_files?.length > 0 && (
                    <div>
                      <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">
                        Recovered Files (showing {Math.min(10, r.data.recovered_files.length)} of {r.data.recovered_files.length})
                      </p>
                      <div className="space-y-1 max-h-48 overflow-auto">
                        {r.data.recovered_files.slice(0, 10).map((f, i) => (
                          <div key={i} className="flex items-center gap-3 p-2 bg-cyber-950/50 rounded text-xs font-mono">
                            <FileText size={11} className="text-slate-600 flex-shrink-0" />
                            <span className="text-slate-400 truncate">{f.filename}</span>
                            <span className="text-slate-600 ml-auto flex-shrink-0">{f.size_human}</span>
                            <span className="text-slate-700 flex-shrink-0">@{f.offset_hex}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
