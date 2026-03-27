// NetworkForensics.jsx
import { useState, useEffect } from 'react'
import { casesAPI, analysisAPI } from '../services/api'
import { EmptyState, Spinner, Badge } from '../components/common/UI'
import { Wifi, Play, AlertTriangle, Globe, Activity } from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import toast from 'react-hot-toast'

export function NetworkForensics() {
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
      setEvidence((r.data.evidence || []).filter(e => e.file_type === 'pcap_file'))
    ).catch(console.error)
  }, [selectedCase])

  useEffect(() => {
    if (!selectedEvidence) return
    setLoading(true)
    analysisAPI.getResults(selectedEvidence).then(r => {
      const pcap = (r.data.results || []).find(x => x.analysis_type === 'network_pcap')
      setResults(pcap?.result_data || null)
    }).finally(() => setLoading(false))
  }, [selectedEvidence])

  const run = async () => {
    if (!selectedEvidence) return
    setRunning(true)
    try {
      await analysisAPI.run({ evidence_id: parseInt(selectedEvidence), analysis_types: ['network_pcap'] })
      toast.success('PCAP analysis started')
      setTimeout(() => {
        analysisAPI.getResults(selectedEvidence).then(r => {
          const pcap = (r.data.results || []).find(x => x.analysis_type === 'network_pcap')
          setResults(pcap?.result_data || null)
        })
      }, 4000)
    } catch { toast.error('Analysis failed') }
    finally { setRunning(false) }
  }

  return (
    <div className="space-y-5 animate-fade-in">
      <h2 className="font-display font-bold text-xl text-white tracking-wider">NETWORK FORENSICS</h2>
      <div className="cyber-card p-4 flex flex-wrap gap-3 items-center">
        <select value={selectedCase} onChange={e => { setSelectedCase(e.target.value); setSelectedEvidence('') }} className="cyber-input text-xs max-w-xs">
          <option value="">— Select Case —</option>
          {cases.map(c => <option key={c.id} value={c.id}>{c.case_number} — {c.title.slice(0, 25)}</option>)}
        </select>
        {selectedCase && (
          <select value={selectedEvidence} onChange={e => setSelectedEvidence(e.target.value)} className="cyber-input text-xs max-w-xs">
            <option value="">— Select PCAP —</option>
            {evidence.map(ev => <option key={ev.id} value={ev.id}>{ev.filename}</option>)}
          </select>
        )}
        {selectedEvidence && (
          <button onClick={run} disabled={running} className="cyber-button-primary flex items-center gap-2 text-xs disabled:opacity-40">
            {running ? <><div className="w-3.5 h-3.5 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Analyzing...</span></> : <><Play size={13} /><span>Analyze PCAP</span></>}
          </button>
        )}
      </div>

      {loading ? <div className="flex items-center justify-center h-48"><Spinner /></div>
      : !selectedEvidence ? <EmptyState icon={Wifi} title="Select a PCAP file" message="Upload .pcap/.pcapng files under Evidence Manager, then analyze here" />
      : !results ? <EmptyState icon={Play} title="Run PCAP Analysis" message="Click Analyze PCAP to extract network intelligence" />
      : (
        <div className="space-y-5">
          {/* Stats */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              ['Total Packets', results.stats?.total_packets ?? '—', 'text-cyber-green'],
              ['Unique Source IPs', results.unique_src_ips ?? '—', 'text-cyber-blue'],
              ['Connections', results.connection_count ?? '—', 'text-cyber-orange'],
              ['Suspicious Events', results.suspicious_activity?.length ?? 0, 'text-red-400'],
            ].map(([label, val, cls]) => (
              <div key={label} className="cyber-card p-4">
                <p className="text-[10px] font-mono text-slate-600 uppercase tracking-widest">{label}</p>
                <p className={`text-2xl font-display font-bold mt-1 ${cls}`}>{val}</p>
              </div>
            ))}
          </div>

          {/* Suspicious activity */}
          {results.suspicious_activity?.length > 0 && (
            <div className="cyber-card p-5 border-orange-500/30">
              <div className="flex items-center gap-2 mb-4">
                <AlertTriangle size={15} className="text-orange-400" />
                <h3 className="text-sm font-semibold text-orange-400 font-display tracking-wider">SUSPICIOUS ACTIVITY</h3>
              </div>
              <div className="space-y-2">
                {results.suspicious_activity.map((s, i) => (
                  <div key={i} className={`p-3 rounded border text-sm ${s.severity === 'high' ? 'bg-red-950/30 border-red-500/30 text-red-300' : 'bg-orange-950/30 border-orange-500/30 text-orange-300'}`}>
                    <span className="font-mono text-[10px] font-bold uppercase mr-2">{s.type?.replace(/_/g, ' ')}</span>
                    {s.description}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Protocol distribution */}
            {results.protocols && (
              <div className="cyber-card p-5">
                <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2"><Activity size={12} />Protocol Distribution</h3>
                <ResponsiveContainer width="100%" height={160}>
                  <BarChart data={Object.entries(results.protocols).map(([name, value]) => ({ name, value }))}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,230,118,0.08)" />
                    <XAxis dataKey="name" tick={{ fill: '#475569', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#475569', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip contentStyle={{ background: '#071422', border: '1px solid rgba(0,230,118,0.2)', borderRadius: '8px', fontSize: '11px' }} />
                    <Bar dataKey="value" fill="#00e676" radius={[3, 3, 0, 0]} name="Packets" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}

            {/* Top source IPs */}
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2"><Globe size={12} />Top Source IPs</h3>
              <div className="space-y-2">
                {(results.top_source_ips || []).slice(0, 6).map((ip, i) => (
                  <div key={i} className="flex items-center gap-3">
                    <span className="text-xs font-mono text-slate-400 w-32 truncate">{ip.ip}</span>
                    <div className="flex-1 h-1.5 bg-cyber-950 rounded-full overflow-hidden">
                      <div className="h-full bg-cyber-green rounded-full" style={{ width: `${Math.min(100, (ip.packets / ((results.top_source_ips?.[0]?.packets || 1)) * 100))}%` }} />
                    </div>
                    <span className="text-[10px] font-mono text-slate-600 w-16 text-right">{ip.packets} pkts</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* DNS queries */}
          {results.dns_queries?.length > 0 && (
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4">DNS QUERIES ({results.dns_queries.length})</h3>
              <div className="space-y-1 max-h-48 overflow-auto">
                {results.dns_queries.map((q, i) => (
                  <div key={i} className="flex items-center gap-3 p-2 bg-cyber-950/50 rounded text-xs font-mono">
                    <span className="text-cyber-green truncate flex-1">{q.query}</span>
                    {q.src && <span className="text-slate-600 flex-shrink-0">{q.src}</span>}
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

export default NetworkForensics
