import { useState, useCallback } from 'react'
import { useDropzone } from 'react-dropzone'
import { Upload, X, AlertTriangle, CheckCircle, Info, XCircle, Loader2 } from 'lucide-react'
import clsx from 'clsx'

// ─── STAT CARD ────────────────────────────────────────────────────────────────

export function StatCard({ label, value, icon: Icon, color = 'green', trend, subtitle }) {
  const colorMap = {
    green: { text: 'text-cyber-green', border: 'border-cyber-green/20', bg: 'bg-cyber-green/5', icon: 'text-cyber-green' },
    red: { text: 'text-red-400', border: 'border-red-500/20', bg: 'bg-red-950/30', icon: 'text-red-400' },
    blue: { text: 'text-blue-400', border: 'border-blue-500/20', bg: 'bg-blue-950/30', icon: 'text-blue-400' },
    orange: { text: 'text-orange-400', border: 'border-orange-500/20', bg: 'bg-orange-950/30', icon: 'text-orange-400' },
    purple: { text: 'text-purple-400', border: 'border-purple-500/20', bg: 'bg-purple-950/30', icon: 'text-purple-400' },
  }
  const c = colorMap[color] || colorMap.green

  return (
    <div className={clsx('cyber-card p-5 relative overflow-hidden', c.border)}>
      <div className={clsx('absolute inset-0 opacity-50', c.bg)} />
      <div className="relative">
        <div className="flex items-start justify-between mb-3">
          <p className="text-xs font-mono text-slate-500 uppercase tracking-widest">{label}</p>
          {Icon && (
            <div className={clsx('p-2 rounded-lg bg-cyber-900/80', c.bg)}>
              <Icon size={16} className={c.icon} />
            </div>
          )}
        </div>
        <div className={clsx('font-display font-bold text-3xl', c.text)}>{value}</div>
        {subtitle && <p className="text-xs text-slate-600 mt-1 font-mono">{subtitle}</p>}
        {trend && (
          <div className={clsx('text-xs mt-2 font-mono', trend.up ? 'text-cyber-green' : 'text-red-400')}>
            {trend.up ? '↑' : '↓'} {trend.value}
          </div>
        )}
      </div>
    </div>
  )
}

// ─── BADGE ────────────────────────────────────────────────────────────────────

const badgeVariants = {
  open: 'badge-green',
  in_progress: 'badge-blue',
  pending_review: 'badge-orange',
  closed: 'badge-gray',
  archived: 'badge-gray',
  critical: 'badge-red',
  high: 'badge-orange',
  medium: 'badge-yellow',
  low: 'badge-blue',
  info: 'badge-gray',
  completed: 'badge-green',
  running: 'badge-blue',
  pending: 'badge-yellow',
  failed: 'badge-red',
  flagged: 'badge-red',
  analyzed: 'badge-green',
  uploaded: 'badge-blue',
  analyzing: 'badge-purple',
  error: 'badge-red',
  clean: 'badge-green',
  suspicious: 'badge-red',
  admin: 'badge-red',
  analyst: 'badge-green',
  investigator: 'badge-blue',
  viewer: 'badge-gray',
}

export function Badge({ value, label }) {
  const v = (value || '').toLowerCase().replace(' ', '_')
  const cls = badgeVariants[v] || 'badge-gray'
  return <span className={cls}>{label || value}</span>
}

// ─── MODAL ────────────────────────────────────────────────────────────────────

export function Modal({ open, onClose, title, children, size = 'md', actions }) {
  if (!open) return null
  const sizeMap = { sm: 'max-w-md', md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-4xl', full: 'max-w-6xl' }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} />
      <div className={clsx(
        'relative w-full cyber-card border-cyber-green/30 flex flex-col max-h-[90vh]',
        sizeMap[size] || sizeMap.md
      )}
        style={{ boxShadow: '0 0 60px rgba(0,230,118,0.15)' }}>
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyber-green/15 flex-shrink-0">
          <h2 className="font-display font-bold text-base text-white tracking-wider">{title}</h2>
          <button onClick={onClose} className="text-slate-600 hover:text-slate-200 transition-colors p-1 rounded hover:bg-cyber-700">
            <X size={16} />
          </button>
        </div>
        {/* Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
        {/* Footer */}
        {actions && (
          <div className="flex items-center justify-end gap-2 px-6 py-4 border-t border-cyber-green/15 flex-shrink-0">
            {actions}
          </div>
        )}
      </div>
    </div>
  )
}

// ─── FILE DROPZONE ────────────────────────────────────────────────────────────

export function FileDropzone({ onFiles, accept, multiple = true, maxSize, label, hint }) {
  const [dragActive, setDragActive] = useState(false)

  const onDrop = useCallback((accepted) => {
    setDragActive(false)
    if (accepted.length > 0) onFiles(accepted)
  }, [onFiles])

  const { getRootProps, getInputProps, isDragActive, acceptedFiles } = useDropzone({
    onDrop,
    accept,
    multiple,
    maxSize,
    onDragEnter: () => setDragActive(true),
    onDragLeave: () => setDragActive(false),
  })

  return (
    <div
      {...getRootProps()}
      className={clsx(
        'relative border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-all duration-200',
        isDragActive
          ? 'border-cyber-green bg-cyber-green/10 scale-[1.01]'
          : 'border-cyber-green/25 hover:border-cyber-green/50 hover:bg-cyber-green/5'
      )}
    >
      <input {...getInputProps()} />
      <div className="flex flex-col items-center gap-3">
        <div className={clsx(
          'p-4 rounded-full transition-all',
          isDragActive ? 'bg-cyber-green/20' : 'bg-cyber-900'
        )}>
          <Upload size={24} className={isDragActive ? 'text-cyber-green' : 'text-slate-500'} />
        </div>
        <div>
          <p className="text-sm font-semibold text-slate-300">
            {label || (isDragActive ? 'Drop files here' : 'Drag & drop files, or click to browse')}
          </p>
          {hint && <p className="text-xs text-slate-600 mt-1 font-mono">{hint}</p>}
        </div>
        {acceptedFiles.length > 0 && (
          <div className="mt-2 space-y-1 w-full max-h-32 overflow-auto">
            {acceptedFiles.map(f => (
              <div key={f.name} className="flex items-center gap-2 text-xs px-3 py-1.5 bg-cyber-green/10 border border-cyber-green/20 rounded text-cyber-green font-mono">
                <CheckCircle size={12} />
                <span className="truncate">{f.name}</span>
                <span className="ml-auto text-slate-500 flex-shrink-0">
                  {(f.size / 1024).toFixed(1)}KB
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

// ─── LOADING SPINNER ──────────────────────────────────────────────────────────

export function Spinner({ size = 20, className }) {
  return (
    <Loader2 size={size} className={clsx('animate-spin text-cyber-green', className)} />
  )
}

// ─── EMPTY STATE ──────────────────────────────────────────────────────────────

export function EmptyState({ icon: Icon, title, message, action }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-center">
      <div className="p-5 rounded-full bg-cyber-800 mb-4">
        {Icon && <Icon size={28} className="text-slate-600" />}
      </div>
      <h3 className="text-base font-semibold text-slate-400 mb-1">{title}</h3>
      {message && <p className="text-sm text-slate-600 max-w-sm">{message}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

// ─── ALERT ───────────────────────────────────────────────────────────────────

const alertTypes = {
  info: { icon: Info, cls: 'border-blue-500/30 bg-blue-950/30 text-blue-300', iconCls: 'text-blue-400' },
  success: { icon: CheckCircle, cls: 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300', iconCls: 'text-emerald-400' },
  warning: { icon: AlertTriangle, cls: 'border-orange-500/30 bg-orange-950/30 text-orange-300', iconCls: 'text-orange-400' },
  error: { icon: XCircle, cls: 'border-red-500/30 bg-red-950/30 text-red-300', iconCls: 'text-red-400' },
}

export function Alert({ type = 'info', title, message }) {
  const { icon: Icon, cls, iconCls } = alertTypes[type] || alertTypes.info
  return (
    <div className={clsx('flex gap-3 p-4 rounded-lg border text-sm', cls)}>
      <Icon size={16} className={clsx('flex-shrink-0 mt-0.5', iconCls)} />
      <div>
        {title && <p className="font-semibold mb-0.5">{title}</p>}
        {message && <p className="opacity-80 text-xs">{message}</p>}
      </div>
    </div>
  )
}

// ─── PROGRESS BAR ─────────────────────────────────────────────────────────────

export function ProgressBar({ value = 0, label, showValue = true }) {
  return (
    <div>
      {(label || showValue) && (
        <div className="flex items-center justify-between mb-1">
          {label && <span className="text-xs text-slate-500 font-mono">{label}</span>}
          {showValue && <span className="text-xs text-cyber-green font-mono">{value}%</span>}
        </div>
      )}
      <div className="progress-bar">
        <div className="progress-fill" style={{ width: `${Math.min(100, value)}%` }} />
      </div>
    </div>
  )
}

// ─── SECTION HEADER ───────────────────────────────────────────────────────────

export function SectionHeader({ title, subtitle, actions }) {
  return (
    <div className="flex items-start justify-between mb-6">
      <div>
        <h2 className="font-display font-bold text-xl text-white tracking-wider">{title}</h2>
        {subtitle && <p className="text-sm text-slate-500 mt-1 font-mono">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  )
}

// ─── COPY BUTTON ──────────────────────────────────────────────────────────────

export function CopyButton({ value }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard.writeText(value)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }
  return (
    <button
      onClick={copy}
      className={clsx(
        'text-[10px] font-mono px-1.5 py-0.5 rounded transition-all',
        copied ? 'text-cyber-green bg-cyber-green/10' : 'text-slate-600 hover:text-slate-300'
      )}
    >
      {copied ? 'COPIED!' : 'COPY'}
    </button>
  )
}
