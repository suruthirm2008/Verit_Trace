import { BrowserRouter, Link, Route, Routes } from 'react-router-dom';
import { ToastProvider } from './components/ToastProvider';
import { AppLayout } from './layouts/AppLayout';
import { DashboardPage } from './pages/DashboardPage';
import { CasesPage } from './pages/CasesPage';
import { CreateCasePage } from './pages/CreateCasePage';
import { CaseDetailsPage } from './pages/CaseDetailsPage';
import { EvidenceVaultPage } from './pages/EvidenceVaultPage';
import { ActivityLogsPage } from './pages/ActivityLogsPage';
import { IntegrityPage } from './pages/IntegrityPage';
import { LogProcessingPage } from './pages/LogProcessingPage';
import { TimelinePage } from './pages/TimelinePage';
import { DetectionsPage } from './pages/DetectionsPage';
import { CorrelationsPage } from './pages/CorrelationsPage';
import { EvidenceExplorerPage } from './pages/EvidenceExplorerPage';
import { TeamPage } from './pages/TeamPage';
import { SettingsPage } from './pages/SettingsPage';

function NotFoundPage() {
  return (
    <AppLayout title="Page Not Found">
      <div className="rounded-xl border border-navy-700 bg-navy-850 p-10 text-center">
        <p className="font-mono text-4xl font-bold text-cyan-400">404</p>
        <p className="mt-2 text-sm text-slate-300">
          The page you requested does not exist in this Stage 0 application.
        </p>
        <Link
          to="/"
          className="mt-5 inline-flex rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500"
        >
          Return to Dashboard
        </Link>
      </div>
    </AppLayout>
  );
}

export function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/cases" element={<CasesPage />} />
          <Route path="/cases/new" element={<CreateCasePage />} />
          <Route path="/cases/:caseId" element={<CaseDetailsPage />} />
          <Route path="/evidence" element={<EvidenceVaultPage />} />
          <Route path="/integrity" element={<IntegrityPage />} />
          <Route path="/logs" element={<LogProcessingPage />} />
          <Route path="/timeline" element={<TimelinePage />} />
          <Route path="/detections" element={<DetectionsPage />} />
          <Route path="/correlations" element={<CorrelationsPage />} />
          <Route path="/explorer" element={<EvidenceExplorerPage />} />
          <Route path="/explorer/:evidenceId" element={<EvidenceExplorerPage />} />
          <Route path="/activity" element={<ActivityLogsPage />} />
          <Route path="/team" element={<TeamPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  );
}

export default App;
