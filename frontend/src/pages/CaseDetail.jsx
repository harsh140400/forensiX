import { useState, useEffect } from 'react'
import { useParams, Link } from 'react-router-dom'
import { casesAPI, analysisAPI } from '../services/api'
import { Badge, Alert, Spinner, ProgressBar } from '../components/common/UI'
import { ArrowLeft, FolderOpen, Upload, BarChart2, FileText, Clock, AlertTriangle, CheckCircle, Activity } from 'lucide-react'
import { format } from 'date-fns'
import toast from 'react-hot-toast'

export default function CaseDetail() {
  const { id } = useParams()
  const [caseData, setCaseData] = useState(null)
  const [evidence, setEvidence] = useState([])
  const [timeline, setTimeline] = useState([])
  const [analysisSummary, setAnalysisSummary] = useState(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState('overview')

  useEffect(() => {
    Promise.all([
      casesAPI.get(id),
      casesAPI.getEvidence(id),
      casesAPI.getTimeline(id),
      analysisAPI.getCaseSummary(id),
    ]).then(([caseRes, evRes, tlRes, anaRes]) => {
      setCaseData(caseRes.data)
      setEvidence(evRes.data.evidence || [])
      setTimeline(tlRes.data.events || [])
      setAnalysisSummary(anaRes.data)
    }).catch(console.error)
    .finally(() => setLoading(false))
  }, [id])

  if (loading) return <div className="flex items-center justify-center h-64"><Spinner /></div>
  if (!caseData) return <Alert type="error" title="Case not found" />

  const tabs = [
    { id: 'overview', label: 'Overview', icon: FolderOpen },
    { id: 'evidence', label: `Evidence (${evidence.length})`, icon: Upload },
    { id: 'analysis', label: 'Analysis', icon: BarChart2 },
    { id: 'timeline', label: 'Timeline', icon: Clock },
  ]

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Back + header */}
      <div>
        <Link to="/cases" className="flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-300 font-mono mb-3 transition-colors">
          <ArrowLeft size={12} /> Back to Cases
        </Link>
        <div className="flex items-start justify-between">
          <div>
            <div className="flex items-center gap-3 mb-1">
              <span className="text-xs font-mono text-slate-600 bg-cyber-900 px-2 py-1 rounded">{caseData.case_number}</span>
              <Badge value={caseData.status} />
              <Badge value={caseData.priority} />
            </div>
            <h2 className="font-display font-bold text-xl text-white tracking-wider">{caseData.title}</h2>
            {caseData.description && <p className="text-sm text-slate-500 mt-1">{caseData.description}</p>}
          </div>
          <Link to="/evidence" className="cyber-button-primary flex items-center gap-2 text-sm">
            <Upload size={14} /> Upload Evidence
          </Link>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 border-b border-cyber-green/10">
        {tabs.map(({ id: tabId, label, icon: Icon }) => (
          <button key={tabId} onClick={() => setTab(tabId)}
            className={`flex items-center gap-2 px-4 py-2.5 text-sm font-semibold transition-all border-b-2 -mb-px ${tab === tabId
              ? 'text-cyber-green border-cyber-green'
              : 'text-slate-500 border-transparent hover:text-slate-300'}`}>
            <Icon size={14} />{label}
          </button>
        ))}
      </div>

      {/* Overview tab */}
      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 space-y-4">
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4">Case Details</h3>
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                {[
                  ['Category', caseData.category || '—'],
                  ['Location', caseData.location || '—'],
                  ['Incident Date', caseData.incident_date ? format(new Date(caseData.incident_date), 'MMM dd, yyyy') : '—'],
                  ['Created', caseData.created_at ? format(new Date(caseData.created_at), 'MMM dd, yyyy HH:mm') : '—'],
                  ['Tags', caseData.tags || '—'],
                  ['Evidence Count', evidence.length],
                ].map(([k, v]) => (
                  <div key={k}>
                    <dt className="text-[10px] font-mono text-slate-600 uppercase tracking-wider">{k}</dt>
                    <dd className="text-sm text-slate-300 mt-0.5">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>

            {analysisSummary && analysisSummary.suspicious_count > 0 && (
              <Alert type="warning" title={`${analysisSummary.suspicious_count} suspicious findings detected`}
                message={`${analysisSummary.total_iocs} IOCs extracted across ${analysisSummary.total_analyses} analyses`} />
            )}
          </div>

          <div className="space-y-4">
            {analysisSummary && (
              <div className="cyber-card p-4">
                <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4">Analysis Summary</h3>
                <div className="space-y-3">
                  {[
                    ['Total Analyses', analysisSummary.total_analyses],
                    ['Suspicious', analysisSummary.suspicious_count],
                    ['Completed', analysisSummary.completed_count],
                    ['Total IOCs', analysisSummary.total_iocs],
                  ].map(([k, v]) => (
                    <div key={k} className="flex justify-between items-center">
                      <span className="text-xs text-slate-500 font-mono">{k}</span>
                      <span className="text-sm font-semibold text-white font-mono">{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Evidence tab */}
      {tab === 'evidence' && (
        <div>
          {evidence.length === 0 ? (
            <div className="cyber-card p-10 text-center">
              <Upload size={28} className="text-slate-600 mx-auto mb-3" />
              <p className="text-slate-500 font-mono text-sm">No evidence uploaded for this case</p>
              <Link to="/evidence" className="cyber-button-primary inline-flex items-center gap-2 mt-4 text-sm">
                <Upload size={14} /> Upload Evidence
              </Link>
            </div>
          ) : (
            <div className="space-y-2">
              {evidence.map(ev => (
                <div key={ev.id} className="cyber-card p-4 flex items-center gap-4">
                  <div className="w-10 h-10 rounded bg-cyber-900 flex items-center justify-center flex-shrink-0">
                    <FileText size={16} className="text-slate-500" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-sm font-semibold text-slate-200 truncate">{ev.filename}</p>
                    <div className="flex items-center gap-3 mt-1">
                      <span className="text-[10px] font-mono text-slate-600">{ev.file_type?.replace('_', ' ')}</span>
                      {ev.md5_hash && <span className="text-[10px] font-mono text-slate-700 truncate max-w-[200px]">{ev.md5_hash}</span>}
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1.5">
                    <Badge value={ev.status} />
                    {ev.is_malicious && <Badge value="suspicious" />}
                    {ev.threat_score > 0 && (
                      <span className="text-[10px] font-mono text-orange-400">Risk: {ev.threat_score}/100</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Timeline tab */}
      {tab === 'timeline' && (
        <div className="cyber-card p-5">
          <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4">Activity Timeline</h3>
          {timeline.length === 0 ? (
            <p className="text-slate-600 font-mono text-sm text-center py-8">No activity recorded yet</p>
          ) : (
            <div className="relative pl-5">
              <div className="absolute left-2 top-2 bottom-2 w-px bg-cyber-green/15" />
              <div className="space-y-4">
                {timeline.map(ev => (
                  <div key={ev.id} className="relative">
                    <div className="absolute -left-3.5 top-1 w-2 h-2 rounded-full bg-cyber-green/40 border border-cyber-green/60" />
                    <div className="cyber-card p-3">
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="text-xs font-mono text-cyber-green">{ev.action?.replace(/_/g, ' ').toUpperCase()}</span>
                        <span className="text-[10px] font-mono text-slate-600">
                          {ev.timestamp ? format(new Date(ev.timestamp), 'MMM dd HH:mm:ss') : '—'}
                        </span>
                      </div>
                      {ev.description && <p className="text-xs text-slate-400">{ev.description}</p>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Analysis tab */}
      {tab === 'analysis' && analysisSummary && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {Object.entries(analysisSummary.severity_distribution || {}).map(([sev, cnt]) => (
              <div key={sev} className={`cyber-card p-4 border ${
                sev === 'critical' ? 'border-red-500/30' : sev === 'high' ? 'border-orange-500/30' :
                sev === 'medium' ? 'border-yellow-500/30' : 'border-slate-700/30'}`}>
                <p className="text-xs font-mono text-slate-600 uppercase tracking-widest">{sev}</p>
                <p className={`text-2xl font-display font-bold mt-1 ${
                  sev === 'critical' ? 'text-red-400' : sev === 'high' ? 'text-orange-400' :
                  sev === 'medium' ? 'text-yellow-400' : 'text-slate-400'}`}>{cnt}</p>
              </div>
            ))}
          </div>

          {analysisSummary.iocs_sample?.length > 0 && (
            <div className="cyber-card p-5">
              <h3 className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-4">
                Indicators of Compromise ({analysisSummary.total_iocs} total)
              </h3>
              <div className="space-y-1.5 max-h-64 overflow-auto">
                {analysisSummary.iocs_sample.map((ioc, i) => (
                  <div key={i} className="flex items-center gap-3 p-2 bg-cyber-900/50 rounded font-mono text-xs">
                    <span className={`badge-gray text-[10px] uppercase flex-shrink-0`}>{ioc.type}</span>
                    <span className="text-slate-400 truncate">{ioc.value}</span>
                    {ioc.context && <span className="text-slate-700 ml-auto flex-shrink-0">{ioc.context}</span>}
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
