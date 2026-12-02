import { Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import Alerts from './pages/Alerts'
import Adoption from './pages/Adoption'
import Audit from './pages/Audit'
import Backup from './pages/Backup'
import InstanceBackups from './pages/InstanceBackups'
import Baseline from './pages/Baseline'
import ConfigGroups from './pages/ConfigGroups'
import Dashboard from './pages/Dashboard'
import Drift from './pages/Drift'
import ExternalServices from './pages/ExternalServices'
import GatewayRoutes from './pages/GatewayRoutes'
import Init from './pages/Init'
import Instances from './pages/Instances'
import License from './pages/License'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Logs from './pages/Logs'
import Terminal from './pages/Terminal'
import PortForwards from './pages/PortForwards'
import NodeDetail from './pages/NodeDetail'
import Nodes from './pages/Nodes'
import Catalog from './pages/Catalog'
import PackageJobs from './pages/PackageJobs'
import Packages from './pages/Packages'
import Products from './pages/Products'
import Registries from './pages/Registries'
import Settings from './pages/Settings'
import SiteSecrets from './pages/SiteSecrets'
import Tasks from './pages/Tasks'
import Tokens from './pages/Tokens'
import Users from './pages/Users'
import Security from './pages/Security'
import Approvals from './pages/Approvals'

export default function App() {
  return (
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
        <Route path="/terminal" element={<Terminal />} />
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
