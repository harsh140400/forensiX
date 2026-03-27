import { useState } from 'react'
import { useAuth } from '../context/AuthContext'
import { authAPI } from '../services/api'
import { Alert } from '../components/common/UI'
import { User, Lock, Shield, Bell, Database, Save, Eye, EyeOff } from 'lucide-react'
import toast from 'react-hot-toast'

export default function Settings() {
  const { user, updateUser } = useAuth()
  const [profileForm, setProfileForm] = useState({ full_name: user?.full_name || '', email: user?.email || '', department: user?.department || '', badge_number: user?.badge_number || '' })
  const [passwordForm, setPasswordForm] = useState({ current_password: '', new_password: '', confirm: '' })
  const [showPwd, setShowPwd] = useState(false)
  const [saving, setSaving] = useState(false)
  const [tab, setTab] = useState('profile')

  const saveProfile = async (e) => {
    e.preventDefault()
    setSaving(true)
    try {
      const { data } = await authAPI.updateProfile(profileForm)
      updateUser(data)
      toast.success('Profile updated')
    } catch { toast.error('Failed to update profile') }
    finally { setSaving(false) }
  }

  const changePassword = async (e) => {
    e.preventDefault()
    if (passwordForm.new_password !== passwordForm.confirm) { toast.error('Passwords do not match'); return }
    setSaving(true)
    try {
      await authAPI.changePassword({ current_password: passwordForm.current_password, new_password: passwordForm.new_password })
      toast.success('Password changed')
      setPasswordForm({ current_password: '', new_password: '', confirm: '' })
    } catch (err) { toast.error(err.response?.data?.detail || 'Failed to change password') }
    finally { setSaving(false) }
  }

  const tabs = [
    { id: 'profile', label: 'Profile', icon: User },
    { id: 'security', label: 'Security', icon: Lock },
    { id: 'system', label: 'System', icon: Shield },
  ]

  return (
    <div className="space-y-5 animate-fade-in max-w-3xl">
      <h2 className="font-display font-bold text-xl text-white tracking-wider">SETTINGS</h2>

      <div className="flex gap-1 border-b border-cyber-green/10">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button key={id} onClick={() => setTab(id)}
            className={`flex items-center gap-2 px-4 py-2.5 text-sm font-semibold transition-all border-b-2 -mb-px ${tab === id ? 'text-cyber-green border-cyber-green' : 'text-slate-500 border-transparent hover:text-slate-300'}`}>
            <Icon size={14} />{label}
          </button>
        ))}
      </div>

      {tab === 'profile' && (
        <div className="cyber-card p-6">
          <div className="flex items-center gap-4 mb-6">
            <div className="w-16 h-16 rounded-full bg-gradient-to-br from-cyber-green/20 to-cyber-blue/20 border border-cyber-green/30 flex items-center justify-center">
              <User size={24} className="text-cyber-green" />
            </div>
            <div>
              <p className="text-base font-semibold text-white">{user?.full_name}</p>
              <p className="text-xs text-slate-500 font-mono">{user?.email}</p>
              <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border mt-1 inline-block ${user?.role === 'admin' ? 'text-red-400 bg-red-950/50 border-red-500/30' : 'text-cyber-green bg-emerald-950/50 border-emerald-500/30'}`}>
                {user?.role?.toUpperCase()}
              </span>
            </div>
          </div>
          <form onSubmit={saveProfile} className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              {[['Full Name', 'full_name', 'text'], ['Email', 'email', 'email'], ['Department', 'department', 'text'], ['Badge Number', 'badge_number', 'text']].map(([label, key, type]) => (
                <div key={key}>
                  <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">{label}</label>
                  <input type={type} value={profileForm[key]} onChange={e => setProfileForm(p => ({ ...p, [key]: e.target.value }))}
                    className="cyber-input" />
                </div>
              ))}
            </div>
            <button type="submit" disabled={saving} className="cyber-button-primary flex items-center gap-2 text-sm">
              <Save size={14} />{saving ? 'Saving...' : 'Save Profile'}
            </button>
          </form>
        </div>
      )}

      {tab === 'security' && (
        <div className="cyber-card p-6">
          <h3 className="text-sm font-semibold text-white mb-4">Change Password</h3>
          <form onSubmit={changePassword} className="space-y-4 max-w-md">
            {[
              ['Current Password', 'current_password'],
              ['New Password', 'new_password'],
              ['Confirm New Password', 'confirm'],
            ].map(([label, key]) => (
              <div key={key}>
                <label className="block text-xs font-mono text-slate-500 uppercase tracking-wider mb-1.5">{label}</label>
                <div className="relative">
                  <Lock size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />
                  <input type={showPwd ? 'text' : 'password'} value={passwordForm[key]}
                    onChange={e => setPasswordForm(p => ({ ...p, [key]: e.target.value }))}
                    className="cyber-input pl-9 pr-9" required />
                  {key === 'confirm' && (
                    <button type="button" onClick={() => setShowPwd(v => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-600">
                      {showPwd ? <EyeOff size={13} /> : <Eye size={13} />}
                    </button>
                  )}
                </div>
              </div>
            ))}
            <Alert type="info" message="Password must be at least 8 characters with uppercase and a digit" />
            <button type="submit" disabled={saving} className="cyber-button-primary flex items-center gap-2 text-sm">
              <Lock size={14} />{saving ? 'Changing...' : 'Change Password'}
            </button>
          </form>
        </div>
      )}

      {tab === 'system' && (
        <div className="space-y-4">
          <div className="cyber-card p-6">
            <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2"><Database size={15} />System Information</h3>
            <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
              {[
                ['Platform', 'ForensiX v1.0'],
                ['Database', 'SQLite (WAL mode)'],
                ['API', 'FastAPI v0.111'],
                ['Auth', 'JWT / bcrypt'],
                ['File Analysis', 'YARA + PE + Entropy'],
                ['Memory Forensics', 'Volatility 3'],
                ['Network Analysis', 'Scapy'],
                ['Report Engine', 'ReportLab PDF'],
              ].map(([k, v]) => (
                <div key={k}>
                  <dt className="text-[10px] font-mono text-slate-600 uppercase tracking-wider">{k}</dt>
                  <dd className="text-sm text-slate-300 font-mono mt-0.5">{v}</dd>
                </div>
              ))}
            </dl>
          </div>
          <div className="cyber-card p-6">
            <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2"><Shield size={15} />Default Credentials</h3>
            <div className="space-y-2 font-mono text-xs">
              <div className="flex items-center gap-3 p-2 bg-cyber-900 rounded">
                <span className="text-slate-500 w-20">Admin:</span>
                <span className="text-cyber-green">admin</span>
                <span className="text-slate-600">/</span>
                <span className="text-slate-400">Admin@12345</span>
              </div>
              <div className="flex items-center gap-3 p-2 bg-cyber-900 rounded">
                <span className="text-slate-500 w-20">Analyst:</span>
                <span className="text-cyber-blue">analyst</span>
                <span className="text-slate-600">/</span>
                <span className="text-slate-400">Analyst@12345</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
