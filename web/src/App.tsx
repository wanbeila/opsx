import { Navigate, Route, Routes } from 'react-router-dom'
import Login from './pages/Login'

// Temporary landing target for the post-login redirect; replaced by the
// real nodes page in a later P3 task.
function NodesPlaceholder() {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        color: '#94a3b8',
      }}
    >
      节点管理页面建设中
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Navigate to="/nodes" replace />} />
      <Route path="/nodes" element={<NodesPlaceholder />} />
      <Route path="*" element={<Navigate to="/nodes" replace />} />
    </Routes>
  )
}