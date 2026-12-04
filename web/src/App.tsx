import { Suspense, lazy } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { Card, Skeleton } from 'antd'
import AppLayout from './components/AppLayout'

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
const Instances = lazy(() => import('./pages/Instances'))
const License = lazy(() => import('./pages/License'))
const Login = lazy(() => import('./pages/Login'))
const Overview = lazy(() => import('./pages/Overview'))
const Logs = lazy(() => import('./pages/Logs'))
const PortForwards = lazy(() => import('./pages/PortForwards'))
const NodeDetail = lazy(() => import('./pages/NodeDetail'))
const Nodes = lazy(() => import('./pages/Nodes'))
const Catalog = lazy(() => import('./pages/Catalog'))
const PackageJobs = lazy(() => import('./pages/PackageJobs'))
const Packages = lazy(() => import('./pages/Packages'))
const Products = lazy(() => import('./pages/Products'))
const Registries = lazy(() => import('./pages/Registries'))
const Settings = lazy(() => import('./pages/Settings'))
const SiteSecrets = lazy(() => import('./pages/SiteSecrets'))
const Tasks = lazy(() => import('./pages/Tasks'))
const Tokens = lazy(() => import('./pages/Tokens'))
const Users = lazy(() => import('./pages/Users'))
const Security = lazy(() => import('./pages/Security'))
const Approvals = lazy(() => import('./pages/Approvals'))

function RouteFallback() {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Card>
        <Skeleton active paragraph={{ rows: 2 }} title={{ width: '28%' }} />
      </Card>
      <Card>
        <Skeleton active paragraph={{ rows: 5 }} title={{ width: '20%' }} />
      </Card>
    </div>
  )
}

export default function App() {
  return (
    <Suspense fallback={<RouteFallback />}>
      <Routes>
        <Route path="/init" element={<Init />} />
        <Route path="/login" element={<Login />} />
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
    </Suspense>
  )
}
