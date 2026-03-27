import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { Shield, Eye, EyeOff, Lock, User, Mail, Building, BadgeCheck } from 'lucide-react'

export default function Register() {
  const { register } = useAuth()
  const [form, setForm] = useState({
    username: '', email: '', full_name: '', password: '',
    confirmPassword: '', role: 'analyst', department: '', badge_number: ''
  })
  const [showPass, setShowPass] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const set = (k) => (e) => setForm(p => ({ ...p, [k]: e.target.value }))

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    if (form.password !== form.confirmPassword) { setError('Passwords do not match'); return }
    setLoading(true)
    try {
      const { confirmPassword, ...data } = form
      await register(data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Registration failed')
    } finally {
      setLoading(false)
    }
  }

  const Field = ({ label, icon: Icon, ...props }) => (
    <div>
      <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">{label}</label>
      <div className="relative">
        {Icon && <Icon size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />}
        <input className={`cyber-input ${Icon ? 'pl-9' : ''}`} {...props} />
      </div>
    </div>
  )

  return (
    <div className="min-h-screen bg-cyber-950 grid-pattern flex items-center justify-center p-4">
      <div className="w-full max-w-lg">
        <div className="text-center mb-6">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl mb-3"
            style={{ background: 'linear-gradient(135deg, rgba(0,230,118,0.2), rgba(0,180,255,0.2))', border: '1px solid rgba(0,230,118,0.3)' }}>
            <Shield size={22} className="text-cyber-green" />
          </div>
          <h1 className="font-display font-bold text-2xl text-white tracking-widest">CREATE ACCOUNT</h1>
          <p className="text-xs text-slate-500 font-mono mt-1">FORENSIX · DIGITAL FORENSICS PLATFORM</p>
        </div>

        <div className="cyber-card p-7">
          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div className="flex items-center gap-2 p-3 rounded-lg bg-red-950/40 border border-red-500/30 text-red-400 text-sm">
                <span>{error}</span>
              </div>
            )}

            <div className="grid grid-cols-2 gap-4">
              <Field label="Username" icon={User} type="text" value={form.username}
                onChange={set('username')} placeholder="username" required />
              <Field label="Full Name" icon={User} type="text" value={form.full_name}
                onChange={set('full_name')} placeholder="Full Name" required />
            </div>

            <Field label="Email Address" icon={Mail} type="email" value={form.email}
              onChange={set('email')} placeholder="analyst@agency.gov" required />

            <div className="grid grid-cols-2 gap-4">
              <Field label="Department" icon={Building} type="text" value={form.department}
                onChange={set('department')} placeholder="Digital Forensics" />
              <Field label="Badge Number" icon={BadgeCheck} type="text" value={form.badge_number}
                onChange={set('badge_number')} placeholder="FX-000" />
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Role</label>
              <select value={form.role} onChange={set('role')} className="cyber-input">
                <option value="analyst">Analyst</option>
                <option value="investigator">Investigator</option>
                <option value="viewer">Viewer</option>
              </select>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Password</label>
                <div className="relative">
                  <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />
                  <input type={showPass ? 'text' : 'password'} value={form.password}
                    onChange={set('password')} className="cyber-input pl-9 pr-9"
                    placeholder="Min 8 chars" required minLength={8} />
                  <button type="button" onClick={() => setShowPass(v => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-600">
                    {showPass ? <EyeOff size={14} /> : <Eye size={14} />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">Confirm</label>
                <div className="relative">
                  <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />
                  <input type="password" value={form.confirmPassword}
                    onChange={set('confirmPassword')} className="cyber-input pl-9"
                    placeholder="Repeat password" required />
                </div>
              </div>
            </div>

            <button type="submit" disabled={loading}
              className="cyber-button-primary w-full py-2.5 flex items-center justify-center gap-2 mt-2">
              {loading ? (
                <>
                  <div className="w-4 h-4 border-2 border-cyber-950/30 border-t-cyber-950 rounded-full animate-spin" />
                  <span>Creating Account...</span>
                </>
              ) : (
                <>
                  <Shield size={15} />
                  <span>CREATE ACCOUNT</span>
                </>
              )}
            </button>
          </form>

          <p className="text-center text-xs text-slate-600 mt-5">
            Already have an account?{' '}
            <Link to="/login" className="text-cyber-green hover:underline">Sign in here</Link>
          </p>
        </div>
      </div>
    </div>
  )
}
