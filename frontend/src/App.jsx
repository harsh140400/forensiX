import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import { AuthProvider, useAuth } from './context/AuthContext'
import Layout from './components/common/Layout'
import Login from './pages/Login'
import Register from './pages/Register'
import Dashboard from './pages/Dashboard'
import Cases from './pages/Cases'
import CaseDetail from './pages/CaseDetail'
import Evidence from './pages/Evidence'
import Analysis from './pages/Analysis'
import Recovery from './pages/Recovery'
import NetworkForensics from './pages/NetworkForensics'
import MemoryForensics from './pages/MemoryForensics'
import Reports from './pages/Reports'
import Settings from './pages/Settings'

function ProtectedRoute({ children }) {
  const { user, loading, initialized } = useAuth()
  if (!initialized || loading) return (
    <div className="min-h-screen bg-cyber-950 flex items-center justify-center">
      <div className="text-center">
        <div className="w-16 h-16 border-2 border-cyber-green/30 border-t-cyber-green rounded-full animate-spin mx-auto mb-4" />
        <p className="text-cyber-green font-mono text-sm">Initializing ForensiX...</p>
      </div>
    </div>
  )
  if (!user) return <Navigate to="/login" replace />
  return children
}

function PublicRoute({ children }) {
  const { user, initialized } = useAuth()
  if (!initialized) return null
  if (user) return <Navigate to="/dashboard" replace />
  return children
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Toaster
          position="top-right"
          toastOptions={{
            style: {
              background: '#071422',
              color: '#e2e8f0',
              border: '1px solid rgba(0,230,118,0.3)',
              fontFamily: 'Inter, sans-serif',
              fontSize: '13px',
            },
            success: { iconTheme: { primary: '#00e676', secondary: '#020408' } },
            error: { iconTheme: { primary: '#ff1744', secondary: '#020408' } },
          }}
        />
        <Routes>
          <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
          <Route path="/register" element={<PublicRoute><Register /></PublicRoute>} />
          <Route path="/" element={<ProtectedRoute><Layout /></ProtectedRoute>}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="dashboard" element={<Dashboard />} />
            <Route path="cases" element={<Cases />} />
            <Route path="cases/:id" element={<CaseDetail />} />
            <Route path="evidence" element={<Evidence />} />
            <Route path="analysis" element={<Analysis />} />
            <Route path="recovery" element={<Recovery />} />
            <Route path="network" element={<NetworkForensics />} />
            <Route path="memory" element={<MemoryForensics />} />
            <Route path="reports" element={<Reports />} />
            <Route path="settings" element={<Settings />} />
          </Route>
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
