import { Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import Dashboard from './pages/Dashboard'
import Init from './pages/Init'
import Login from './pages/Login'
import Nodes from './pages/Nodes'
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
      </Route>
      <Route path="*" element={<Navigate to="/nodes" replace />} />
    </Routes>
  )
}
