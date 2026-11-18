import { Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import Dashboard from './pages/Dashboard'
import Init from './pages/Init'
import Login from './pages/Login'
import Logs from './pages/Logs'
import Nodes from './pages/Nodes'
import Packages from './pages/Packages'
import Tasks from './pages/Tasks'
import Tokens from './pages/Tokens'

export default function App() {
  return (
    <Routes>
      <Route path="/init" element={<Init />} />
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Navigate to="/nodes" replace />} />
      <Route element={<AppLayout />}>
        <Route path="/nodes" element={<Nodes />} />
        <Route path="/tokens" element={<Tokens />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/tasks" element={<Tasks />} />
        <Route path="/logs" element={<Logs />} />
        <Route path="/packages" element={<Packages />} />
      </Route>
      <Route path="*" element={<Navigate to="/nodes" replace />} />
    </Routes>
  )
}
