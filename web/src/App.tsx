import { Suspense, lazy } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { Spin } from 'antd'
import AppLayout from './components/AppLayout'
import Overview from './pages/Overview'
import Nodes from './pages/Nodes'
import Catalog from './pages/Catalog'
import Instances from './pages/Instances'
import Tasks from './pages/Tasks'

const Alerts = lazy(() => import('./pages/Alerts'))
const Adoption = lazy(() => import('./pages/Adoption'))
const Audit = lazy(() => import('./pages/Audit'))
const Backup = lazy(() => import('./pages/Backup'))
const InstanceBackups = lazy(() => import('./pages/InstanceBackups'))
const Baseline = lazy(() => import('./pages/Baseline'))
const ConfigGroups = lazy(() => import('./pages/ConfigGroups'))
const Dashboard = lazy(() => import('./pages/Dashboard'))
const Drift = lazy(() => import('./pages/Drift'))
const ExternalServices = lazy(() => import('./pages/ExternalServices'))
const GatewayRoutes = lazy(() => import('./pages/GatewayRoutes'))
const Init = lazy(() => import('./pages/Init'))
const License = lazy(() => import('./pages/License'))
const Login = lazy(() => import('./pages/Login'))
const Logs = lazy(() => import('./pages/Logs'))
const PortForwards = lazy(() => import('./pages/PortForwards'))
const NodeDetail = lazy(() => import('./pages/NodeDetail'))
const PackageJobs = lazy(() => import('./pages/PackageJobs'))
const Packages = lazy(() => import('./pages/Packages'))
const Products = lazy(() => import('./pages/Products'))
const Registries = lazy(() => import('./pages/Registries'))
const Settings = lazy(() => import('./pages/Settings'))
const SiteSecrets = lazy(() => import('./pages/SiteSecrets'))
const Tokens = lazy(() => import('./pages/Tokens'))
const Users = lazy(() => import('./pages/Users'))
const Security = lazy(() => import('./pages/Security'))
const Approvals = lazy(() => import('./pages/Approvals'))

function AuthFallback() {
  return (
    <div
      style={{
        height: '100dvh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: '#f5f6f8',
      }}
    >
      <Spin />
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route
        path="/init"
        element={
          <Suspense fallback={<AuthFallback />}>
            <Init />
          </Suspense>
        }
      />
      <Route
        path="/login"
        element={
          <Suspense fallback={<AuthFallback />}>
            <Login />
          </Suspense>
        }
      />
      <Route path="/" element={<Navigate to="/overview" replace />} />
      <Route element={<AppLayout />}>
        <Route path="/overview" element={<Overview />} />
        <Route path="/nodes" element={<Nodes />} />
        <Route path="/nodes/:id" element={<NodeDetail />} />
        <Route path="/tokens" element={<Tokens />} />
        <Route path="/baseline" element={<Baseline />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/tasks" element={<Tasks />} />
        <Route path="/package-jobs" element={<PackageJobs />} />
        <Route path="/logs" element={<Logs />} />
        <Route path="/port-forwards" element={<PortForwards />} />
        <Route path="/packages" element={<Packages />} />
        <Route path="/catalog" element={<Catalog />} />
        <Route path="/instances" element={<Instances />} />
        <Route path="/drift" element={<Drift />} />
        <Route path="/products" element={<Products />} />
        <Route path="/gateway-routes" element={<GatewayRoutes />} />
        <Route path="/config-groups" element={<ConfigGroups />} />
        <Route path="/external-services" element={<ExternalServices />} />
        <Route path="/registries" element={<Registries />} />
        <Route path="/adoptions" element={<Adoption />} />
        <Route path="/site-secrets" element={<SiteSecrets />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/users" element={<Users />} />
        <Route path="/security" element={<Security />} />
        <Route path="/approvals" element={<Approvals />} />
        <Route path="/backup" element={<Backup />} />
        <Route path="/instance-backups" element={<InstanceBackups />} />
        <Route path="/license" element={<License />} />
        <Route path="/settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/overview" replace />} />
    </Routes>
  )
}
