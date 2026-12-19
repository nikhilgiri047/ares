import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from './components/theme-provider';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Scanner from './pages/Scanner';
import Findings from './pages/Findings';
import AttackGraph from './pages/AttackGraph';
import Reports from './pages/Reports';
import Settings from './pages/Settings';
import Login from './pages/Login';
import Remediation from './pages/Remediation';
import ThreatModel from './pages/ThreatModel';
import Compliance from './pages/Compliance';
import SBOM from './pages/SBOM';
import CICD from './pages/CICD';
import AuditLogs from './pages/AuditLogs';
import Evidence from './pages/Evidence';
import Risk from './pages/Risk';
import Policies from './pages/Policies';
import Cloud from './pages/Cloud';
import Secrets from './pages/Secrets';
import SupplyChain from './pages/SupplyChain';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 60 * 1000,
      refetchOnWindowFocus: false,
    },
  },
});

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider defaultTheme="dark" storageKey="ares-theme">
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/" element={<Layout />}>
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="scanner" element={<Scanner />} />
              <Route path="findings" element={<Findings />} />
              <Route path="attack-graph" element={<AttackGraph />} />
              <Route path="remediation" element={<Remediation />} />
              <Route path="threat-model" element={<ThreatModel />} />
              <Route path="compliance" element={<Compliance />} />
              <Route path="sbom" element={<SBOM />} />
              <Route path="cicd" element={<CICD />} />
              <Route path="audit" element={<AuditLogs />} />
              <Route path="evidence" element={<Evidence />} />
              <Route path="risk" element={<Risk />} />
              <Route path="policies" element={<Policies />} />
              <Route path="cloud" element={<Cloud />} />
              <Route path="secrets" element={<Secrets />} />
              <Route path="supply-chain" element={<SupplyChain />} />
              <Route path="reports" element={<Reports />} />
              <Route path="settings" element={<Settings />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </ThemeProvider>
    </QueryClientProvider>
  );
}

export default App;
