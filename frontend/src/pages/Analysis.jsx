import { useState, useEffect } from 'react'
import { casesAPI, analysisAPI, uploadAPI } from '../services/api'
import { Badge, Spinner, EmptyState, Alert, ProgressBar, Modal } from '../components/common/UI'
import { Search, Play, CheckCircle, AlertTriangle, XCircle, Clock, ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'
import toast from 'react-hot-toast'
import clsx from 'clsx'

const ANALYSIS_TYPES = [
  { id: 'file_hash', label: 'Cryptographic Hashing', desc: 'MD5, SHA-1, SHA-256, SHA-512', group: 'File' },
  { id: 'entropy', label: 'Entropy Analysis', desc: 'Detect encryption, packing, compression', group: 'File' },
  { id: 'yara_scan', label: 'YARA Malware Scan', desc: 'Match against malware signatures', group: 'File' },
  { id: 'pe_analysis', label: 'PE File Analysis', desc: 'Windows executable analysis', group: 'File' },
  { id: 'string_extraction', label: 'String & IOC Extraction', desc: 'URLs, IPs, emails, registry keys', group: 'File' },
  { id: 'metadata', label: 'Metadata Extraction', desc: 'File metadata and properties', group: 'Metadata' },
  { id: 'exif', label: 'EXIF Data', desc: 'Image EXIF including GPS coords', group: 'Metadata' },
  { id: 'network_pcap', label: 'PCAP Analysis', desc: 'Network traffic analysis', group: 'Network' },
  { id: 'memory_forensics', label: 'Memory Forensics', desc: 'Volatility memory analysis', group: 'Memory' },
]

const severityConfig = {
  critical: { cls: 'text-red-400 bg-red-950/30 border-red-500/30', dot: 'bg-red-400' },
  high: { cls: 'text-orange-400 bg-orange-950/30 border-orange-500/30', dot: 'bg-orange-400' },
  medium: { cls: 'text-yellow-400 bg-yellow-950/30 border-yellow-500/30', dot: 'bg-yellow-400' },
  low: { cls: 'text-blue-400 bg-blue-950/30 border-blue-500/30', dot: 'bg-blue-400' },
  info: { cls: 'text-slate-400 bg-slate-900/30 border-slate-600/30', dot: 'bg-slate-400' },
}

function ResultCard({ result }) {
  const [expanded, setExpanded] = useState(false)
  const sv = severityConfig[result.severity] || severityConfig.info

  return (
    <div className={clsx('cyber-card border', result.is_suspicious ? 'border-orange-500/30' : 'border-cyber-green/15')}>
      <button onClick={() => setExpanded(v => !v)} className="w-full flex items-center gap-3 p-4 text-left">
        <div className={clsx('w-2 h-2 rounded-full flex-shrink-0', sv.dot)} />
        <div className="flex-1 min-w-0">
          <p className="text-sm font-semibold text-slate-200">{result.analysis_name}</p>
          {result.result_summary && (
            <p className="text-xs text-slate-500 mt-0.5 font-mono truncate">{result.result_summary}</p>
          )}
        </div>
        <div className="flex items-center gap-2 flex-shrink-0">
          {result.is_suspicious && <AlertTriangle size={13} className="text-orange-400" />}
          <Badge value={result.status} />
          {result.severity && (
            <span className={clsx('text-[10px] font-mono px-1.5 py-0.5 rounded border uppercase', sv.cls)}>
              {result.severity}
            </span>
          )}
          {result.duration_seconds && (
            <span className="text-[10px] font-mono text-slate-600 flex items-center gap-1">
              <Clock size={9} />{result.duration_seconds.toFixed(1)}s
            </span>
          )}
          {expanded ? <ChevronDown size={14} className="text-slate-500" /> : <ChevronRight size={14} className="text-slate-500" />}
        </div>
      </button>

      {expanded && (
        <div className="px-4 pb-4 border-t border-cyber-green/10 pt-4 space-y-4">
          {result.error_message && (
            <Alert type="error" title="Analysis Error" message={result.error_message} />
          )}

          {result.findings?.length > 0 && (
            <div>
              <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">Findings</p>
              <div className="space-y-1">
                {result.findings.map((f, i) => (
                  <div key={i} className="flex items-start gap-2 text-xs text-slate-400 font-mono">
                    <span className="text-orange-400 flex-shrink-0">→</span>
                    <span>{f}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.indicators?.length > 0 && (
            <div>
              <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">
                IOCs ({result.indicators.length})
              </p>
              <div className="space-y-1 max-h-48 overflow-auto">
                {result.indicators.map((ioc, i) => (
                  <div key={i} className="flex items-center gap-2 p-1.5 bg-cyber-900/50 rounded text-xs font-mono">
                    <span className="badge-gray text-[10px]">{ioc.type}</span>
                    <span className="text-slate-400 truncate">{ioc.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.result_data && (
            <div>
              <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">Raw Data</p>
              <pre className="bg-cyber-950 rounded p-3 text-[10px] font-mono text-slate-500 overflow-auto max-h-64 border border-cyber-green/10">
                {JSON.stringify(result.result_data, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function Analysis() {
  const [cases, setCases] = useState([])
  const [selectedCase, setSelectedCase] = useState('')
  const [evidence, setEvidence] = useState([])
  const [selectedEvidence, setSelectedEvidence] = useState('')
  const [selectedTypes, setSelectedTypes] = useState(['file_hash', 'entropy', 'yara_scan'])
  const [results, setResults] = useState([])
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState(false)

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
    analysisAPI.getResults(selectedEvidence)
      .then(r => setResults(r.data.results || []))
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [selectedEvidence])

  const toggleType = (t) => setSelectedTypes(prev =>
    prev.includes(t) ? prev.filter(x => x !== t) : [...prev, t]
  )

  const runAnalysis = async () => {
    if (!selectedEvidence || !selectedTypes.length) return
    setRunning(true)
    try {
      await analysisAPI.run({ evidence_id: parseInt(selectedEvidence), analysis_types: selectedTypes })
      toast.success(`${selectedTypes.length} analysis task(s) queued`)
      setTimeout(() => {
        analysisAPI.getResults(selectedEvidence).then(r => setResults(r.data.results || []))
      }, 2000)
    } catch (err) {
      toast.error('Failed to start analysis')
    } finally {
      setRunning(false)
    }
  }

  const groups = [...new Set(ANALYSIS_TYPES.map(t => t.group))]

  return (
    <div className="space-y-5 animate-fade-in">
      <div>
        <h2 className="font-display font-bold text-xl text-white tracking-wider">FILE ANALYSIS</h2>
        <p className="text-xs text-slate-500 font-mono mt-0.5">Forensic analysis suite</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Left: configure */}
        <div className="space-y-4">
          <div className="cyber-card p-4 space-y-3">
            <p className="text-xs font-mono text-slate-500 uppercase tracking-widest">Select Target</p>
            <select value={selectedCase} onChange={e => { setSelectedCase(e.target.value); setSelectedEvidence('') }}
              className="cyber-input text-xs">
              <option value="">— Select Case —</option>
              {cases.map(c => <option key={c.id} value={c.id}>{c.case_number} — {c.title.slice(0, 30)}</option>)}
            </select>
            {selectedCase && (
              <select value={selectedEvidence} onChange={e => setSelectedEvidence(e.target.value)} className="cyber-input text-xs">
                <option value="">— Select Evidence —</option>
                {evidence.map(ev => <option key={ev.id} value={ev.id}>{ev.filename.slice(0, 35)}</option>)}
              </select>
            )}
          </div>

          <div className="cyber-card p-4">
            <p className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-3">Analysis Modules</p>
            {groups.map(group => (
              <div key={group} className="mb-4">
                <p className="text-[10px] font-mono text-slate-600 uppercase tracking-widest mb-2 flex items-center gap-1.5">
                  <span className="w-1 h-3 bg-cyber-green/40 rounded-full" />{group}
                </p>
                <div className="space-y-1">
                  {ANALYSIS_TYPES.filter(t => t.group === group).map(t => (
                    <label key={t.id} className={clsx(
                      'flex items-start gap-2.5 p-2.5 rounded cursor-pointer transition-colors',
                      selectedTypes.includes(t.id) ? 'bg-cyber-green/10 border border-cyber-green/25' : 'hover:bg-cyber-700/40'
                    )}>
                      <input type="checkbox" checked={selectedTypes.includes(t.id)}
                        onChange={() => toggleType(t.id)}
                        className="mt-0.5 accent-cyber-green" />
                      <div>
                        <p className="text-xs font-semibold text-slate-300">{t.label}</p>
                        <p className="text-[10px] text-slate-600 font-mono mt-0.5">{t.desc}</p>
                      </div>
                    </label>
                  ))}
                </div>
              </div>
            ))}

            <button
              onClick={runAnalysis}
              disabled={running || !selectedEvidence || !selectedTypes.length}
              className="cyber-button-primary w-full flex items-center justify-center gap-2 mt-2 disabled:opacity-40">
              {running
                ? <><div className="w-4 h-4 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Queuing...</span></>
                : <><Play size={14} /><span>Run {selectedTypes.length} Analysis</span></>}
            </button>
          </div>
        </div>

        {/* Right: results */}
        <div className="lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-sm font-semibold text-white">{results.length} Analysis Result(s)</p>
            {selectedEvidence && (
              <button onClick={() => analysisAPI.getResults(selectedEvidence).then(r => setResults(r.data.results || []))}
                className="cyber-button-secondary text-xs px-3 py-1.5 flex items-center gap-1.5">
                <RefreshCw size={11} /><span>Refresh</span>
              </button>
            )}
          </div>

          {loading ? (
            <div className="flex items-center justify-center h-48"><Spinner /></div>
          ) : !selectedEvidence ? (
            <EmptyState icon={Search} title="Select evidence to analyze"
              message="Choose a case and evidence file, then select analysis modules to run" />
          ) : results.length === 0 ? (
            <EmptyState icon={Play} title="No analysis results yet"
              message="Run analysis modules to examine this evidence" />
          ) : (
            <div className="space-y-2">
              {results.map(r => <ResultCard key={r.id} result={r} />)}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
