import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { Shield, Eye, EyeOff, Lock, User, AlertCircle, Zap } from 'lucide-react'

export default function Login() {
  const { login } = useAuth()
  const [form, setForm] = useState({ username: '', password: '' })
  const [showPass, setShowPass] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(form)
    } catch (err) {
      setError(err.response?.data?.detail || 'Authentication failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="relative flex items-center justify-center min-h-screen p-4 overflow-hidden bg-cyber-950 grid-pattern">
      {/* Background effects */}
      <div className="absolute inset-0 pointer-events-none">
        <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[600px] h-[600px] rounded-full opacity-5"
          style={{ background: 'radial-gradient(circle, #00e676 0%, transparent 70%)' }} />
        <div className="scan-line" style={{ top: '0' }} />
      </div>

      <div className="relative z-10 w-full max-w-md">
        {/* Header */}
        <div className="mb-8 text-center">
          <div className="relative inline-flex items-center justify-center w-16 h-16 mb-4 rounded-xl"
            style={{ background: 'linear-gradient(135deg, rgba(0,230,118,0.2), rgba(0,180,255,0.2))', border: '1px solid rgba(0,230,118,0.3)' }}>
            <Shield size={28} className="text-cyber-green" />
            <span className="absolute w-2 h-2 rounded-full top-1 right-1 bg-cyber-green animate-pulse" />
          </div>
          <h1 className="mb-1 text-3xl font-bold tracking-widest text-white font-display">FORENSIX</h1>
          <p className="font-mono text-xs tracking-widest text-slate-500">DIGITAL FORENSICS PLATFORM</p>
        </div>

        {/* Card */}
        <div className="p-8 cyber-card" style={{ boxShadow: '0 0 60px rgba(0,230,118,0.08)' }}>
          <div className="flex items-center gap-2 mb-6">
            <div className="w-1 h-5 rounded-full bg-cyber-green" />
            <h2 className="text-lg font-bold tracking-wider text-white font-display">SECURE ACCESS</h2>
            <Zap size={14} className="ml-auto text-cyber-green" />
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div className="flex items-center gap-2 p-3 text-sm text-red-400 border rounded-lg bg-red-950/40 border-red-500/30">
                <AlertCircle size={14} />
                <span>{error}</span>
              </div>
            )}

            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Username</label>
              <div className="relative">
                <User size={14} className="absolute -translate-y-1/2 left-3 top-1/2 text-slate-600" />
                <input
                  type="text"
                  value={form.username}
                  onChange={e => setForm(p => ({ ...p, username: e.target.value }))}
                  className="cyber-input pl-9"
                  placeholder="Enter username"
                  required
                  autoFocus
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Password</label>
              <div className="relative">
                <Lock size={14} className="absolute -translate-y-1/2 left-3 top-1/2 text-slate-600" />
                <input
                  type={showPass ? 'text' : 'password'}
                  value={form.password}
                  onChange={e => setForm(p => ({ ...p, password: e.target.value }))}
                  className="cyber-input pl-9 pr-9"
                  placeholder="Enter password"
                  required
                />
                <button type="button" onClick={() => setShowPass(v => !v)}
                  className="absolute -translate-y-1/2 right-3 top-1/2 text-slate-600 hover:text-slate-300">
                  {showPass ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="cyber-button-primary w-full py-2.5 flex items-center justify-center gap-2 mt-2"
            >
              {loading ? (
                <>
                  <div className="w-4 h-4 border-2 rounded-full border-cyber-950/30 border-t-cyber-950 animate-spin" />
                  <span>Authenticating...</span>
                </>
              ) : (
                <>
                  <Shield size={15} />
                  <span>ACCESS SYSTEM</span>
                </>
              )}
            </button>
          </form>

          {/* Demo credentials */}
          <div className="p-3 mt-5 border rounded-lg bg-cyber-900/50 border-cyber-green/10">
            <p className="text-[10px] font-mono text-slate-600 uppercase tracking-widest mb-2">Demo Credentials</p>
            <div className="space-y-1">
              <p className="text-[11px] font-mono text-slate-500">
                <span className="text-cyber-green">admin</span> / Admin@12345
              </p>
              <p className="text-[11px] font-mono text-slate-500">
                <span className="text-cyber-blue">analyst</span> / Analyst@12345
              </p>
            </div>
          </div>

          <p className="mt-5 text-xs text-center text-slate-600">
            No account?{' '}
            <Link to="/register" className="text-cyber-green hover:underline">Register here</Link>
          </p>
        </div>

        <p className="text-center text-[10px] text-slate-700 mt-6 font-mono">
          FORENSIX v1.0 · All access attempts are logged and monitored
        </p>
      </div>
    </div>
  )
}
