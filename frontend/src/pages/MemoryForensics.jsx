import { useState, useEffect } from 'react'
import { casesAPI, analysisAPI } from '../services/api'
import { EmptyState, Spinner, Badge, Alert } from '../components/common/UI'
import { Brain, Play, AlertTriangle, Cpu, Network, Terminal } from 'lucide-react'
import toast from 'react-hot-toast'

export default function MemoryForensics() {
  const [cases, setCases] = useState([])
  const [selectedCase, setSelectedCase] = useState('')
  const [evidence, setEvidence] = useState([])
  const [selectedEvidence, setSelectedEvidence] = useState('')
  const [results, setResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState(false)

  useEffect(() => {
    casesAPI.list({ page_size: 100 }).then(r => setCases(r.data.cases)).catch(console.error)
  }, [])

  useEffect(() => {
    if (!selectedCase) return
    casesAPI.getEvidence(selectedCase).then(r =>
      setEvidence((r.data.evidence || []).filter(e => e.file_type === 'memory_dump'))
    ).catch(console.error)
  }, [selectedCase])

  useEffect(() => {
    if (!selectedEvidence) return
    setLoading(true)
    analysisAPI.getResults(selectedEvidence).then(r => {
      const mem = (r.data.results || []).find(x => x.analysis_type === 'memory_forensics')
      setResults(mem?.result_data || null)
    }).finally(() => setLoading(false))
  }, [selectedEvidence])

  const run = async () => {
    if (!selectedEvidence) return
    setRunning(true)
    try {
      await analysisAPI.run({ evidence_id: parseInt(selectedEvidence), analysis_types: ['memory_forensics'] })
      toast.success('Memory analysis started')
      setTimeout(() => {
        analysisAPI.getResults(selectedEvidence).then(r => {
          const mem = (r.data.results || []).find(x => x.analysis_type === 'memory_forensics')
          setResults(mem?.result_data || null)
        })
      }, 5000)
    } catch { toast.error('Analysis failed') }
    finally { setRunning(false) }
  }

  return (
    <div className="space-y-5 animate-fade-in">
      <h2 className="font-display font-bold text-xl text-white tracking-wider">MEMORY FORENSICS</h2>
      <div className="cyber-card p-4 flex flex-wrap gap-3 items-center">
        <select value={selectedCase} onChange={e => { setSelectedCase(e.target.value); setSelectedEvidence('') }} className="cyber-input text-xs max-w-xs">
          <option value="">— Select Case —</option>
          {cases.map(c => <option key={c.id} value={c.id}>{c.case_number} — {c.title.slice(0, 25)}</option>)}
        </select>
        {selectedCase && (
          <select value={selectedEvidence} onChange={e => setSelectedEvidence(e.target.value)} className="cyber-input text-xs max-w-xs">
            <option value="">— Select Memory Dump —</option>
            {evidence.map(ev => <option key={ev.id} value={ev.id}>{ev.filename}</option>)}
          </select>
        )}
        {selectedEvidence && (
          <button onClick={run} disabled={running} className="cyber-button-primary flex items-center gap-2 text-xs disabled:opacity-40">
            {running ? <><div className="w-3.5 h-3.5 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Analyzing...</span></> : <><Play size={13} /><span>Run Volatility</span></>}
          </button>
        )}
      </div>

      {!results?.volatility_available && results && (
        <Alert type="info" title="Volatility Not Installed"
          message="Showing simulated data. Install Volatility3 for real memory analysis." />
      )}

      {loading ? <div className="flex items-center justify-center h-48"><Spinner /></div>
      : !selectedEvidence ? <EmptyState icon={Brain} title="Select a memory dump" message="Upload .mem, .dmp, .raw files and analyze here" />
      : !results ? <EmptyState icon={Play} title="Run memory analysis" message="Click Run Volatility to start analysis" />
      : (
        <div className="space-y-5">
          {/* OS profile */}
          {results.os_profile && (
            <div className="cyber-card p-4 flex items-center gap-3">
              <Cpu size={16} className="text-cyber-blue" />
              <span className="text-sm text-slate-300 font-mono">OS: <strong className="text-cyber-blue">{results.os_profile.profile}</strong></span>
              <span className="text-xs text-slate-600 font-mono ml-auto">Size: {(results.file_size / 1024 / 1024).toFixed(0)} MB</span>
            </div>
          )}

          {/* Suspicious processes */}
          {results.suspicious_processes?.length > 0 && (
            <div className="cyber-card p-5 border-red-500/30">
              <div className="flex items-center gap-2 mb-4">
                <AlertTriangle size={15} className="text-red-400" />
                <h3 className="text-sm font-semibold text-red-400 font-display tracking-wider">
                  SUSPICIOUS PROCESSES ({results.suspicious_processes.length})
                </h3>
              </div>
              <div className="space-y-2">
                {results.suspicious_processes.map((p, i) => (
                  <div key={i} className="p-3 bg-red-950/20 border border-red-500/20 rounded">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-sm font-mono font-bold text-red-300">{p.name}</span>
                      <span className="text-[10px] font-mono text-slate-600">PID: {p.pid}</span>
                      <Badge value={p.risk_level || 'high'} />
                    </div>
                    {p.flags?.map((f, j) => (
                      <p key={j} className="text-xs text-red-400 font-mono">→ {f}</p>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Process list */}
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2">
                <Cpu size={12} />Process List ({results.processes?.processes?.length || 0})
              </h3>
              <div className="space-y-1 max-h-64 overflow-auto">
                {(results.processes?.processes || []).map((p, i) => (
                  <div key={i} className={`flex items-center gap-3 p-2 rounded text-xs font-mono ${results.suspicious_processes?.some(s => s.pid === p.pid) ? 'bg-red-950/20 border border-red-500/15' : 'hover:bg-cyber-900/50'}`}>
                    <span className="text-slate-600 w-12 flex-shrink-0">{p.pid}</span>
                    <span className={`flex-1 truncate ${results.suspicious_processes?.some(s => s.pid === p.pid) ? 'text-red-300' : 'text-slate-300'}`}>{p.name}</span>
                    <span className="text-slate-700 flex-shrink-0">{p.threads}t</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Network connections */}
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2">
                <Network size={12} />Network Connections
              </h3>
              <div className="space-y-1 max-h-64 overflow-auto">
                {(results.network_connections?.connections || []).map((c, i) => (
                  <div key={i} className={`p-2 rounded text-[10px] font-mono border ${c.local?.includes('4444') || c.foreign?.includes('4444') ? 'bg-red-950/20 border-red-500/20' : 'border-transparent hover:bg-cyber-900/50'}`}>
                    <div className="flex items-center gap-2">
                      <span className={`badge-gray text-[9px]`}>{c.protocol}</span>
                      <span className="text-slate-400 truncate">{c.local} → {c.foreign}</span>
                    </div>
                    <div className="flex items-center gap-2 mt-0.5 text-slate-600">
                      <span>{c.state}</span>
                      <span>|</span>
                      <span>{c.process} (PID {c.pid})</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Command history */}
          {results.command_history?.commands?.length > 0 && (
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2">
                <Terminal size={12} />Command History
              </h3>
              <div className="space-y-2">
                {results.command_history.commands.map((c, i) => (
                  <div key={i} className="p-3 bg-cyber-950/50 rounded border border-cyber-green/10 font-mono">
                    <div className="text-[10px] text-slate-600 mb-1">{c.process} (PID {c.pid})</div>
                    <div className="text-xs text-cyber-green break-all">{c.cmdline}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
