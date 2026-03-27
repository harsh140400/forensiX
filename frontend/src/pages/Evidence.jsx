import { useState, useEffect } from 'react'
import { casesAPI, uploadAPI } from '../services/api'
import { FileDropzone, Modal, Badge, Spinner, EmptyState, ProgressBar, CopyButton } from '../components/common/UI'
import { Upload, FileText, HardDrive, Trash2, Eye, RefreshCw, AlertTriangle, CheckCircle } from 'lucide-react'
import { format } from 'date-fns'
import toast from 'react-hot-toast'
import clsx from 'clsx'

function humanSize(bytes) {
  if (!bytes) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let s = bytes
  for (const u of units) {
    if (s < 1024) return `${s.toFixed(1)} ${u}`
    s /= 1024
  }
  return `${s.toFixed(1)} PB`
}

export default function Evidence() {
  const [cases, setCases] = useState([])
  const [selectedCase, setSelectedCase] = useState('')
  const [evidence, setEvidence] = useState([])
  const [loading, setLoading] = useState(false)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [selectedFiles, setSelectedFiles] = useState([])
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  const [selectedEv, setSelectedEv] = useState(null)
  const [evDetail, setEvDetail] = useState(null)

  useEffect(() => {
    casesAPI.list({ page_size: 100 }).then(r => setCases(r.data.cases)).catch(console.error)
  }, [])

  useEffect(() => {
    if (!selectedCase) return
    setLoading(true)
    casesAPI.getEvidence(selectedCase)
      .then(r => setEvidence(r.data.evidence || []))
      .catch(() => toast.error('Failed to load evidence'))
      .finally(() => setLoading(false))
  }, [selectedCase])

  const handleUpload = async () => {
    if (!selectedCase || !selectedFiles.length) return
    setUploading(true)
    setUploadProgress(0)

    try {
      if (selectedFiles.length === 1) {
        const fd = new FormData()
        fd.append('file', selectedFiles[0])
        await uploadAPI.uploadEvidence(selectedCase, fd, setUploadProgress)
      } else {
        const fd = new FormData()
        selectedFiles.forEach(f => fd.append('files', f))
        await uploadAPI.uploadBulk(selectedCase, fd)
      }
      toast.success(`${selectedFiles.length} file(s) uploaded successfully`)
      setUploadOpen(false)
      setSelectedFiles([])
      casesAPI.getEvidence(selectedCase).then(r => setEvidence(r.data.evidence || []))
    } catch (err) {
      toast.error('Upload failed')
    } finally {
      setUploading(false)
    }
  }

  const handleDelete = async (evId) => {
    if (!confirm('Delete this evidence? This cannot be undone.')) return
    try {
      await uploadAPI.deleteEvidence(evId)
      toast.success('Evidence deleted')
      setEvidence(prev => prev.filter(e => e.id !== evId))
    } catch {
      toast.error('Failed to delete evidence')
    }
  }

  const viewDetail = async (ev) => {
    setSelectedEv(ev)
    try {
      const { data } = await uploadAPI.getEvidenceInfo(ev.id)
      setEvDetail(data)
    } catch { setEvDetail(null) }
  }

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-display font-bold text-xl text-white tracking-wider">EVIDENCE MANAGER</h2>
          <p className="text-xs text-slate-500 font-mono mt-0.5">Upload and manage digital evidence</p>
        </div>
        <button onClick={() => setUploadOpen(true)} disabled={!selectedCase}
          className="cyber-button-primary flex items-center gap-2 disabled:opacity-40">
          <Upload size={15} /><span>Upload Evidence</span>
        </button>
      </div>

      {/* Case selector */}
      <div className="cyber-card p-4 flex items-center gap-4">
        <label className="text-xs font-mono text-slate-500 uppercase tracking-wider flex-shrink-0">Select Case</label>
        <select value={selectedCase} onChange={e => setSelectedCase(e.target.value)} className="cyber-input max-w-sm">
          <option value="">— Choose a case —</option>
          {cases.map(c => (
            <option key={c.id} value={c.id}>{c.case_number} — {c.title}</option>
          ))}
        </select>
        {selectedCase && (
          <button onClick={() => casesAPI.getEvidence(selectedCase).then(r => setEvidence(r.data.evidence || []))}
            className="cyber-button-secondary text-xs px-3 py-1.5 flex items-center gap-1.5">
            <RefreshCw size={12} /><span>Refresh</span>
          </button>
        )}
        {selectedCase && (
          <span className="ml-auto text-xs font-mono text-slate-600">{evidence.length} evidence items</span>
        )}
      </div>

      {/* Evidence list */}
      {!selectedCase ? (
        <EmptyState icon={HardDrive} title="Select a case" message="Choose a case above to view and manage its evidence" />
      ) : loading ? (
        <div className="flex items-center justify-center h-48"><Spinner /></div>
      ) : evidence.length === 0 ? (
        <EmptyState icon={Upload} title="No evidence uploaded"
          message="Upload disk images, PCAP files, memory dumps, and other digital evidence"
          action={<button onClick={() => setUploadOpen(true)} className="cyber-button-primary flex items-center gap-2 text-sm"><Upload size={14} /><span>Upload First Evidence</span></button>} />
      ) : (
        <div className="space-y-2">
          {evidence.map(ev => (
            <div key={ev.id} className={clsx(
              'cyber-card p-4 flex items-center gap-4',
              ev.is_malicious && 'border-red-500/30'
            )}>
              <div className="w-10 h-10 rounded bg-cyber-900 flex items-center justify-center flex-shrink-0">
                <FileText size={16} className={ev.is_malicious ? 'text-red-400' : 'text-slate-500'} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <p className="text-sm font-semibold text-slate-200 truncate">{ev.filename}</p>
                  {ev.is_malicious && <AlertTriangle size={13} className="text-red-400 flex-shrink-0" />}
                </div>
                <div className="flex items-center gap-3 mt-1 flex-wrap">
                  <span className="text-[10px] font-mono text-slate-600">{ev.file_type?.replace('_', ' ')}</span>
                  <span className="text-[10px] font-mono text-slate-700">{humanSize(ev.file_size)}</span>
                  {ev.entropy && (
                    <span className={clsx('text-[10px] font-mono',
                      ev.entropy > 7.5 ? 'text-red-400' : ev.entropy > 7.0 ? 'text-orange-400' : 'text-slate-600')}>
                      Entropy: {ev.entropy?.toFixed(3)}
                    </span>
                  )}
                  {ev.md5_hash && (
                    <span className="text-[10px] font-mono text-slate-700 truncate max-w-[180px]">{ev.md5_hash}</span>
                  )}
                </div>
              </div>
              <div className="flex items-center gap-2 flex-shrink-0">
                <Badge value={ev.status} />
                {ev.threat_score > 0 && (
                  <span className={clsx('text-[10px] font-mono px-1.5 py-0.5 rounded border',
                    ev.threat_score > 70 ? 'text-red-400 bg-red-950/30 border-red-500/30' :
                    ev.threat_score > 40 ? 'text-orange-400 bg-orange-950/30 border-orange-500/30' :
                    'text-yellow-400 bg-yellow-950/30 border-yellow-500/30')}>
                    Risk {ev.threat_score}%
                  </span>
                )}
                <button onClick={() => viewDetail(ev)} className="p-1.5 text-slate-600 hover:text-cyber-blue transition-colors"><Eye size={14} /></button>
                <button onClick={() => handleDelete(ev.id)} className="p-1.5 text-slate-600 hover:text-red-400 transition-colors"><Trash2 size={14} /></button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Upload modal */}
      <Modal open={uploadOpen} onClose={() => { setUploadOpen(false); setSelectedFiles([]) }}
        title="UPLOAD EVIDENCE" size="lg"
        actions={<>
          <button onClick={() => { setUploadOpen(false); setSelectedFiles([]) }} className="cyber-button-secondary text-sm">Cancel</button>
          <button onClick={handleUpload} disabled={uploading || !selectedFiles.length}
            className="cyber-button-primary flex items-center gap-2 text-sm disabled:opacity-40">
            {uploading
              ? <><div className="w-3.5 h-3.5 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" /><span>Uploading... {uploadProgress}%</span></>
              : <><Upload size={14} /><span>Upload {selectedFiles.length} File(s)</span></>}
          </button>
        </>}>
        <div className="space-y-4">
          {uploading && <ProgressBar value={uploadProgress} label="Upload progress" />}
          <div className="p-3 rounded bg-cyber-900/50 border border-cyber-green/10 text-xs font-mono text-slate-500">
            <span className="text-cyber-green">Case:</span> {cases.find(c => c.id == selectedCase)?.case_number} — {cases.find(c => c.id == selectedCase)?.title}
          </div>
          <FileDropzone
            onFiles={setSelectedFiles}
            hint="Supports: .dd, .img, .pcap, .mem, .dmp, .pdf, .docx, images, executables and more"
            label="Drop evidence files here"
          />
          {selectedFiles.length > 0 && (
            <div className="p-3 rounded bg-emerald-950/20 border border-emerald-500/20 text-xs text-emerald-400 font-mono">
              <CheckCircle size={12} className="inline mr-1.5" />
              {selectedFiles.length} file(s) ready — {humanSize(selectedFiles.reduce((s, f) => s + f.size, 0))} total
            </div>
          )}
        </div>
      </Modal>

      {/* Evidence detail modal */}
      <Modal open={!!selectedEv} onClose={() => { setSelectedEv(null); setEvDetail(null) }}
        title="EVIDENCE DETAIL" size="lg">
        {evDetail && (
          <div className="space-y-4 text-sm">
            <div className="grid grid-cols-2 gap-4">
              {[
                ['Filename', evDetail.original_filename],
                ['File Type', evDetail.file_type],
                ['Size', humanSize(evDetail.file_size)],
                ['MIME Type', evDetail.mime_type || '—'],
                ['Status', <Badge key="s" value={evDetail.status} />],
                ['Threat Score', evDetail.threat_score ?? 0],
              ].map(([k, v]) => (
                <div key={k}>
                  <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-1">{k}</p>
                  <div className="text-slate-300">{v}</div>
                </div>
              ))}
            </div>
            <div className="space-y-2">
              {[['MD5', evDetail.md5_hash], ['SHA-1', evDetail.sha1_hash], ['SHA-256', evDetail.sha256_hash]].map(([name, hash]) => hash && (
                <div key={name} className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-slate-600 w-14 flex-shrink-0">{name}</span>
                  <div className="hash-display flex-1 text-[10px]">{hash}</div>
                  <CopyButton value={hash} />
                </div>
              ))}
            </div>
            {evDetail.entropy && (
              <div className="p-3 rounded bg-cyber-900/50 border border-cyber-green/10">
                <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-1">Entropy Analysis</p>
                <p className="text-cyber-green font-mono text-lg font-bold">{evDetail.entropy?.toFixed(4)} bits</p>
                {evDetail.is_encrypted && <p className="text-xs text-red-400 mt-1">⚠ High entropy — possible encryption or packing</p>}
              </div>
            )}
            {evDetail.chain_of_custody && (
              <div>
                <p className="text-[10px] font-mono text-slate-600 uppercase tracking-wider mb-2">Chain of Custody</p>
                <div className="space-y-1">
                  {Object.entries(evDetail.chain_of_custody).map(([k, v]) => (
                    <div key={k} className="flex justify-between text-xs font-mono">
                      <span className="text-slate-600">{k.replace(/_/g, ' ')}</span>
                      <span className="text-slate-400">{String(v)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}
