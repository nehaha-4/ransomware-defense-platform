import React, { useState } from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
import Sidebar, { MobileNav } from './components/Sidebar'
import Header from './components/Header'
import Dashboard from './pages/Dashboard'
import ThreatDetection from './pages/ThreatDetection'
import FileMonitoring from './pages/FileMonitoring'
import NetworkMonitoring from './pages/NetworkMonitoring'
import ResponsePrevention from './pages/ResponsePrevention'
import IncidentDetail from './pages/IncidentDetail'
import AuditLogs from './pages/AuditLogs'
import NegotiationSimulator from './pages/NegotiationSimulator'
import Settings from './pages/Settings'
import Scanner from './pages/Scanner'
import Users from './pages/Users'
import Login from './pages/Login'
import ThreatResponsePopup from './components/ThreatResponsePopup'
import AlertToasts from './components/AlertToasts'
import ErrorBoundary from './components/ErrorBoundary'
import RoleBanner from './components/RoleBanner'
import Alerts from './pages/Alerts'
import LiveProtection from './pages/LiveProtection'
import HostMonitoring from './pages/HostMonitoring'
import Backups from './pages/Backups'
import { AlertProvider } from './alerts/AlertContext'
import { useSession, type Role } from './lib/auth'
import { RoleContext } from './lib/role'


function AdminOnly({ role, children }: { role: Role; children: React.ReactElement }) {
  return role === 'admin' ? children : <Navigate to="/" replace />
}

/** The signed-in console. `role` decides which pages and actions are available. */
export function AppShell({ role, sessionToken = '' }: { role: Role; sessionToken?: string }) {
  const [operatorToken, setOperatorToken] = useState('')
  const location = useLocation()
  const effectiveToken = operatorToken || (role === 'admin' ? sessionToken : '')
  return (
    <RoleContext.Provider value={role}>
    <AlertProvider>
    <div className={`min-h-screen app-bg text-gray-100 ${role === 'admin' ? 'role-admin' : 'role-user'}`}>
      <Header />
      <MobileNav />
      <div className="flex">
        <Sidebar />
        <main className="flex-1 min-w-0 p-4 md:p-6 lg:p-8">
          <RoleBanner />
          <ErrorBoundary key={location.pathname}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/scanner" element={<Scanner />} />
            <Route path="/detection" element={<ThreatDetection />} />
            <Route path="/detection/:incidentId" element={<IncidentDetail />} />
            <Route path="/risk" element={<Navigate to="/detection" replace />} />
            <Route path="/file-monitoring" element={<FileMonitoring />} />
            <Route path="/network" element={<NetworkMonitoring />} />
            <Route path="/host-monitoring" element={<HostMonitoring />} />
            <Route path="/ml" element={<Navigate to="/host-monitoring" replace />} />
            <Route path="/backups" element={<AdminOnly role={role}><Backups /></AdminOnly>} />
            <Route path="/response" element={<AdminOnly role={role}><ResponsePrevention operatorToken={effectiveToken} onOperatorTokenChange={setOperatorToken} sessionAuthorized={role === 'admin' && Boolean(sessionToken) && !operatorToken} /></AdminOnly>} />
            <Route path="/protection" element={<AdminOnly role={role}><LiveProtection /></AdminOnly>} />
            <Route path="/audit" element={<AdminOnly role={role}><AuditLogs /></AdminOnly>} />
            <Route path="/users" element={<AdminOnly role={role}><Users /></AdminOnly>} />
            <Route path="/negotiation" element={<NegotiationSimulator />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          </ErrorBoundary>
        </main>
      </div>
      {role === 'admin' ? <ThreatResponsePopup operatorToken={effectiveToken} /> : null}
      <AlertToasts />
    </div>
    </AlertProvider>
    </RoleContext.Provider>
  )
}

export default function App() {
  const session = useSession()
  if (!session) return <Login />
  return <AppShell role={session.user.role} sessionToken={session.offline ? '' : session.token} />
}
