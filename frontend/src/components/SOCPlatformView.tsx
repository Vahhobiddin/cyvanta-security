import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Activity,
  Terminal,
  Server,
  Cpu,
  FileText,
  Download,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Search,
  Play,
  Eye,
  Lock,
  Wifi,
  WifiOff,
  Send,
  Layers,
  GitCompare,
  Sparkles,
  Database
} from 'lucide-react';

export type SOCTabId =
  | 'overview'
  | 'network-assessment'
  | 'network-monitoring'
  | 'endpoint-security'
  | 'ai-analyst'
  | 'reports';

interface SOCPlatformViewProps {
  adminToken: string;
  wsConnected: boolean;
  lastWsEvent: string;
  autoRefreshEnabled: boolean;
  setAutoRefreshEnabled: (val: boolean) => void;
  onLogout: () => void;
  onBackToWebsite: () => void;
}

export const SOCPlatformView: React.FC<SOCPlatformViewProps> = ({
  adminToken,
  wsConnected,
  lastWsEvent,
  autoRefreshEnabled,
  setAutoRefreshEnabled,
  onLogout,
  onBackToWebsite
}) => {
  const [activeTab, setActiveTab] = useState<SOCTabId>('overview');
  const [globalError, setGlobalError] = useState<string>('');
  const [globalSuccess, setGlobalSuccess] = useState<string>('');

  // A. Security Overview State
  const [overviewData, setOverviewData] = useState<any>(null);

  // B. Network Assessment (Nmap) State
  const [scopesList, setScopesList] = useState<any[]>([]);
  const [nmapStatus, setNmapStatus] = useState<any>(null);
  const [scansList, setScansList] = useState<any[]>([]);
  const [assetsList, setAssetsList] = useState<any[]>([]);
  const [selectedScan, setSelectedScan] = useState<any>(null);

  const [scanScopeId, setScanScopeId] = useState<string>('SCOPE-LAB-DEFAULT');
  const [scanProfile, setScanProfile] = useState<string>('SECURITY_EXPOSURE_REVIEW');
  const [scanTargetsInput, setScanTargetsInput] = useState<string>('10.20.1.10, 10.20.1.25, 10.20.2.18');
  const [scanAuthRef, setScanAuthRef] = useState<string>(
    'Authorized Internal Lab Security Review (Ticket #CYV-LAB-2026)'
  );
  const [scanOwnershipConfirmed, setScanOwnershipConfirmed] = useState<boolean>(false);
  const [scanUseDemoXml, setScanUseDemoXml] = useState<boolean>(false);
  const [scanSubmitting, setScanSubmitting] = useState<boolean>(false);

  // C. Network Monitoring (TShark) State
  const [telemetryData, setTelemetryData] = useState<any>(null);

  // D. Endpoint Security (Wazuh) State
  const [wazuhPageData, setWazuhPageData] = useState<any>(null);
  const [wazuhSeverityFilter, setWazuhSeverityFilter] = useState<string>('ALL');
  const [wazuhSearchQuery, setWazuhSearchQuery] = useState<string>('');
  const [wazuhTesting, setWazuhTesting] = useState<boolean>(false);

  // E. AI Security Analyst (Google Gemini) State
  const [aiAnalysesList, setAiAnalysesList] = useState<any[]>([]);
  const [geminiStatus, setGeminiStatus] = useState<any>(null);
  const [selectedAiJob, setSelectedAiJob] = useState<any>(null);
  const [aiTitleInput, setAiTitleInput] = useState<string>(
    'Comprehensive Network, Traffic & Endpoint Posture Assessment'
  );
  const [aiSelectedScanId, setAiSelectedScanId] = useState<string>('');
  const [aiIncludeNmap, setAiIncludeNmap] = useState<boolean>(true);
  const [aiIncludeTshark, setAiIncludeTshark] = useState<boolean>(true);
  const [aiIncludeWazuh, setAiIncludeWazuh] = useState<boolean>(true);
  const [aiApproveChecked, setAiApproveChecked] = useState<boolean>(false);
  const [aiAllowOfflineFallback, setAiAllowOfflineFallback] = useState<boolean>(true);
  const [aiLoading, setAiLoading] = useState<boolean>(false);
  const [followupQuestion, setFollowupQuestion] = useState<string>('');
  const [followupLoading, setFollowupLoading] = useState<boolean>(false);

  // F. Reports State
  const [reportsList, setReportsList] = useState<any[]>([]);
  const [selectedReport, setSelectedReport] = useState<any>(null);
  const [reportTitleInput, setReportTitleInput] = useState<string>(
    'CYVANTA Executive & Technical Security Assessment Report'
  );
  const [reportGenerating, setReportGenerating] = useState<boolean>(false);
  const [compareBaseId, setCompareBaseId] = useState<string>('');
  const [compareTargetId, setCompareTargetId] = useState<string>('');
  const [comparisonResult, setComparisonResult] = useState<any>(null);

  const authHeaders = useCallback(
    () => ({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`
    }),
    [adminToken]
  );

  // Fetchers for each SOC module
  const fetchOverview = useCallback(async () => {
    try {
      const resp = await fetch('/api/v1/soc/overview', { headers: authHeaders() });
      if (resp.status === 401 || resp.status === 403) {
        onLogout();
        return;
      }
      if (resp.ok) {
        const data = await resp.json();
        setOverviewData(data);
      }
    } catch {
      setGlobalError('Unable to reach FastAPI backend (/api/v1/soc/overview).');
    }
  }, [authHeaders, onLogout]);

  const fetchNetworkAssessmentData = useCallback(async () => {
    try {
      const [scResp, scansResp, astResp] = await Promise.all([
        fetch('/api/v1/assessments/scopes', { headers: authHeaders() }),
        fetch('/api/v1/assessments/scans?limit=25', { headers: authHeaders() }),
        fetch('/api/v1/assessments/assets?limit=50', { headers: authHeaders() })
      ]);
      if (scResp.ok) {
        const scData = await scResp.json();
        setScopesList(scData.scopes || []);
        setNmapStatus(scData.nmap_status || null);
      }
      if (scansResp.ok) {
        const sData = await scansResp.json();
        const list = sData.scans || [];
        setScansList(list);
        if (list.length > 0 && !selectedScan) {
          setSelectedScan(list[0]);
        } else if (selectedScan) {
          const updated = list.find((x: any) => x.scan_id === selectedScan.scan_id);
          if (updated) setSelectedScan(updated);
        }
      }
      if (astResp.ok) {
        const aData = await astResp.json();
        setAssetsList(aData.assets || []);
      }
    } catch {
      setGlobalError('Failed to load Network Assessment data from backend.');
    }
  }, [authHeaders, selectedScan]);

  const fetchMonitoringTelemetry = useCallback(async () => {
    try {
      const resp = await fetch('/api/v1/monitoring/telemetry?limit=40&include_demo=true', {
        headers: authHeaders()
      });
      if (resp.ok) {
        setTelemetryData(await resp.json());
      }
    } catch {
      setGlobalError('Failed to load TShark monitoring telemetry.');
    }
  }, [authHeaders]);

  const fetchWazuhEndpointData = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        severity: wazuhSeverityFilter,
        search: wazuhSearchQuery,
        include_demo: 'true'
      });
      const resp = await fetch(`/api/v1/endpoint/wazuh?${params.toString()}`, {
        headers: authHeaders()
      });
      if (resp.ok) {
        setWazuhPageData(await resp.json());
      }
    } catch {
      setGlobalError('Failed to load Wazuh endpoint security status.');
    }
  }, [authHeaders, wazuhSeverityFilter, wazuhSearchQuery]);

  const fetchAiAnalyses = useCallback(async () => {
    try {
      const [aiResp, scansResp] = await Promise.all([
        fetch('/api/v1/ai/analyses', { headers: authHeaders() }),
        fetch('/api/v1/assessments/scans?limit=15', { headers: authHeaders() })
      ]);
      if (aiResp.ok) {
        const data = await aiResp.json();
        const list = data.analyses || [];
        setAiAnalysesList(list);
        setGeminiStatus(data.gemini_status || null);
        if (list.length > 0 && !selectedAiJob) {
          setSelectedAiJob(list[0]);
        } else if (selectedAiJob) {
          const updated = list.find((x: any) => x.analysis_id === selectedAiJob.analysis_id);
          if (updated) setSelectedAiJob(updated);
        }
      }
      if (scansResp.ok) {
        const sData = await scansResp.json();
        setScansList(sData.scans || []);
      }
    } catch {
      setGlobalError('Failed to load AI Security Analyst jobs.');
    }
  }, [authHeaders, selectedAiJob]);

  const fetchReports = useCallback(async () => {
    try {
      const resp = await fetch('/api/v1/reports', { headers: authHeaders() });
      if (resp.ok) {
        const data = await resp.json();
        const list = data.reports || [];
        setReportsList(list);
        if (list.length > 0 && !selectedReport) {
          setSelectedReport(list[0]);
        }
        if (list.length >= 2 && !compareBaseId && !compareTargetId) {
          setCompareBaseId(list[1].report_id);
          setCompareTargetId(list[0].report_id);
        }
      }
    } catch {
      setGlobalError('Failed to load security reports.');
    }
  }, [authHeaders, selectedReport, compareBaseId, compareTargetId]);

  const refreshActiveTab = useCallback(() => {
    setGlobalError('');
    fetchOverview();
    if (activeTab === 'network-assessment') fetchNetworkAssessmentData();
    if (activeTab === 'network-monitoring') fetchMonitoringTelemetry();
    if (activeTab === 'endpoint-security') fetchWazuhEndpointData();
    if (activeTab === 'ai-analyst') fetchAiAnalyses();
    if (activeTab === 'reports') fetchReports();
  }, [
    activeTab,
    fetchOverview,
    fetchNetworkAssessmentData,
    fetchMonitoringTelemetry,
    fetchWazuhEndpointData,
    fetchAiAnalyses,
    fetchReports
  ]);

  useEffect(() => {
    refreshActiveTab();
  }, [activeTab]);

  useEffect(() => {
    if (!autoRefreshEnabled) return;
    const timer = setInterval(() => {
      refreshActiveTab();
    }, 6000);
    return () => clearInterval(timer);
  }, [autoRefreshEnabled, refreshActiveTab]);

  // Action Handlers
  const handleCreateNmapScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setGlobalError('');
    setGlobalSuccess('');
    if (!scanOwnershipConfirmed) {
      setGlobalError(
        'Authorization Required: You must confirm ownership or explicit authorization before starting a scan.'
      );
      return;
    }
    const targets = scanTargetsInput
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    if (targets.length === 0) {
      setGlobalError('Please enter at least one authorized IP or CIDR target.');
      return;
    }

    setScanSubmitting(true);
    try {
      const resp = await fetch('/api/v1/assessments/scans', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          scope_id: scanScopeId,
          profile: scanProfile,
          targets,
          ownership_confirmed: scanOwnershipConfirmed,
          authorization_reference: scanAuthRef,
          use_demo_dataset: scanUseDemoXml
        })
      });
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setGlobalError(body.detail || `Scan creation failed (HTTP ${resp.status}).`);
        setScanSubmitting(false);
        return;
      }
      setGlobalSuccess(
        `Authorized scan job ${body.scan_id} queued (${body.profile}). Monitoring progress...`
      );
      setSelectedScan(body);
      setTimeout(() => fetchNetworkAssessmentData(), 700);
      setTimeout(() => fetchNetworkAssessmentData(), 1800);
    } catch {
      setGlobalError('Network error while submitting scan job.');
    }
    setScanSubmitting(false);
  };

  const handleSeedDemoTelemetry = async () => {
    setGlobalError('');
    setGlobalSuccess('');
    try {
      const resp = await fetch('/api/v1/monitoring/sensor/demo-seed', {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setGlobalSuccess(data.message || 'Seeded labeled demo telemetry.');
        fetchMonitoringTelemetry();
        fetchOverview();
      } else {
        setGlobalError(data.detail || 'Could not seed demo telemetry.');
      }
    } catch {
      setGlobalError('Failed to reach demo telemetry endpoint.');
    }
  };

  const handleSeedDemoWazuh = async () => {
    setGlobalError('');
    setGlobalSuccess('');
    try {
      const resp = await fetch('/api/v1/endpoint/wazuh/seed-demo', {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setGlobalSuccess(data.message || 'Seeded labeled demo Wazuh alerts.');
        fetchWazuhEndpointData();
        fetchOverview();
      } else {
        setGlobalError(data.detail || 'Could not seed demo Wazuh alerts.');
      }
    } catch {
      setGlobalError('Failed to reach Wazuh demo endpoint.');
    }
  };

  const handleTestWazuhConnection = async () => {
    setWazuhTesting(true);
    setGlobalError('');
    try {
      const resp = await fetch('/api/v1/admin/wazuh/test', {
        method: 'POST',
        headers: authHeaders()
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setGlobalSuccess(`Wazuh connection check complete: ${data.display_status || data.status}`);
        fetchWazuhEndpointData();
      }
    } catch {
      setGlobalError('Could not test Wazuh connection.');
    }
    setWazuhTesting(false);
  };

  const handlePrepareAiEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    setAiLoading(true);
    setGlobalError('');
    setGlobalSuccess('');
    try {
      const resp = await fetch('/api/v1/ai/analyses/prepare', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          title: aiTitleInput,
          scan_id: aiSelectedScanId || null,
          include_nmap: aiIncludeNmap,
          include_tshark: aiIncludeTshark,
          include_wazuh: aiIncludeWazuh,
          include_demo_data: true
        })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setGlobalError(data.detail || 'Failed to prepare sanitized evidence.');
        setAiLoading(false);
        return;
      }
      setSelectedAiJob(data);
      setAiApproveChecked(false);
      setGlobalSuccess(
        `Sanitized evidence bundle prepared (${data.analysis_id}). Review the JSON below and approve before running Gemini analysis.`
      );
      fetchAiAnalyses();
    } catch {
      setGlobalError('Error preparing AI evidence bundle.');
    }
    setAiLoading(false);
  };

  const handleApproveAndRunGemini = async () => {
    if (!selectedAiJob) return;
    if (!aiApproveChecked) {
      setGlobalError(
        'Please check the Data Approval confirmation box after reviewing the sanitized evidence payload.'
      );
      return;
    }
    setAiLoading(true);
    setGlobalError('');
    setGlobalSuccess('');
    try {
      const resp = await fetch(
        `/api/v1/ai/analyses/${encodeURIComponent(selectedAiJob.analysis_id)}/approve-and-run`,
        {
          method: 'POST',
          headers: authHeaders(),
          body: JSON.stringify({
            data_approved: true,
            allow_offline_fallback: aiAllowOfflineFallback
          })
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setGlobalError(data.detail || `AI analysis failed (HTTP ${resp.status}).`);
        setAiLoading(false);
        return;
      }
      setSelectedAiJob(data);
      setGlobalSuccess(
        `AI Security Analysis ${data.analysis_id} completed (${data.findings?.length || 0} evidence-backed findings generated).`
      );
      fetchAiAnalyses();
      fetchOverview();
    } catch {
      setGlobalError('Network error while executing AI analysis.');
    }
    setAiLoading(false);
  };

  const handleAskFollowup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAiJob || !followupQuestion.trim()) return;
    setFollowupLoading(true);
    setGlobalError('');
    try {
      const resp = await fetch(
        `/api/v1/ai/analyses/${encodeURIComponent(selectedAiJob.analysis_id)}/ask`,
        {
          method: 'POST',
          headers: authHeaders(),
          body: JSON.stringify({ question: followupQuestion.trim() })
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setFollowupQuestion('');
        fetchAiAnalyses();
      } else {
        setGlobalError(data.detail || 'Follow-up question failed.');
      }
    } catch {
      setGlobalError('Error sending follow-up question.');
    }
    setFollowupLoading(false);
  };

  const handleGenerateReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setReportGenerating(true);
    setGlobalError('');
    setGlobalSuccess('');
    try {
      const resp = await fetch('/api/v1/reports', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          title: reportTitleInput,
          scan_id: selectedScan?.scan_id || null,
          analysis_id: selectedAiJob?.analysis_id || null,
          include_demo: true
        })
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setSelectedReport(data);
        setGlobalSuccess(
          `Generated 11-section Security Report ${data.report_id}. Ready for inspection and PDF export.`
        );
        fetchReports();
      } else {
        setGlobalError(data.detail || 'Could not generate security report.');
      }
    } catch {
      setGlobalError('Network error generating report.');
    }
    setReportGenerating(false);
  };

  const handleDownloadReportPdf = async (reportId: string) => {
    setGlobalError('');
    try {
      const resp = await fetch(`/api/v1/reports/${encodeURIComponent(reportId)}/pdf`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${adminToken}` }
      });
      if (!resp.ok) {
        setGlobalError(`PDF export failed (HTTP ${resp.status}).`);
        return;
      }
      const blob = await resp.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `CYVANTA-Security-Report-${reportId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setGlobalSuccess(`Downloaded PDF report CYVANTA-Security-Report-${reportId}.pdf.`);
    } catch {
      setGlobalError('Failed to download PDF report.');
    }
  };

  const handleCompareReports = async () => {
    if (!compareBaseId || !compareTargetId) return;
    setGlobalError('');
    try {
      const params = new URLSearchParams({
        base_report_id: compareBaseId,
        target_report_id: compareTargetId
      });
      const resp = await fetch(`/api/v1/reports/compare?${params.toString()}`, {
        headers: authHeaders()
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setComparisonResult(data);
      } else {
        setGlobalError(data.detail || 'Could not compare reports.');
      }
    } catch {
      setGlobalError('Error comparing security reports.');
    }
  };

  const wazuhDisplayStatus =
    overviewData?.integrations?.wazuh?.display_status ||
    wazuhPageData?.display_status ||
    'WAZUH NOT CONNECTED';
  const isWazuhConnected = Boolean(
    overviewData?.integrations?.wazuh?.connected || wazuhPageData?.wazuh?.connected
  );

  return (
    <main className="relative z-10 py-8 lg:py-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
      {/* Top SOC Platform Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
            <Shield className="w-3.5 h-3.5" />
            <span>CYVANTA // AI-POWERED CYBERSECURITY ASSESSMENT &amp; SOC PLATFORM</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-white mt-1">
            Security Operations &amp; Intelligent Assessment Center
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 text-xs font-mono px-3 py-2 rounded-lg bg-[#080F23] border border-slate-800">
            {wsConnected ? (
              <>
                <Wifi className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-300">WS LIVE</span>
              </>
            ) : (
              <>
                <WifiOff className="w-3.5 h-3.5 text-slate-400" />
                <span className="text-slate-400">{lastWsEvent}</span>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={() => setAutoRefreshEnabled(!autoRefreshEnabled)}
            className={`liquid-glass inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-mono border transition-colors ${
              autoRefreshEnabled
                ? 'bg-emerald-950/40 text-emerald-300 border-emerald-500/40'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                autoRefreshEnabled ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'
              }`}
            />
            <span>Auto-Sync: {autoRefreshEnabled ? 'ON' : 'OFF'}</span>
          </button>

          <button
            type="button"
            onClick={refreshActiveTab}
            className="liquid-glass inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-mono bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
            <span>Sync</span>
          </button>

          <button
            type="button"
            onClick={onLogout}
            className="liquid-glass inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-mono bg-rose-950/60 hover:bg-rose-900/60 text-rose-200 border border-rose-500/40"
          >
            <span>Sign Out</span>
          </button>

          <button
            type="button"
            onClick={onBackToWebsite}
            className="liquid-glass inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white"
          >
            <span>Main Website</span>
          </button>
        </div>
      </div>

      {/* SOC 6-Module Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 bg-[#070D1F] p-2 rounded-2xl border border-slate-800/90">
        {[
          { id: 'overview' as SOCTabId, label: 'A. Security Overview', icon: Layers },
          { id: 'network-assessment' as SOCTabId, label: 'B. Network Assessment (Nmap)', icon: Server },
          { id: 'network-monitoring' as SOCTabId, label: 'C. Network Monitoring (TShark)', icon: Terminal },
          { id: 'endpoint-security' as SOCTabId, label: 'D. Endpoint Security (Wazuh)', icon: ShieldAlert },
          { id: 'ai-analyst' as SOCTabId, label: 'E. AI Security Analyst (Gemini)', icon: Sparkles },
          { id: 'reports' as SOCTabId, label: 'F. Reports & PDF Export', icon: FileText }
        ].map((tab) => {
          const IconComp = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`liquid-glass inline-flex items-center gap-2 px-3.5 py-2.5 rounded-xl text-xs font-mono transition-all ${
                active
                  ? 'bg-blue-600 text-white font-semibold shadow-md shadow-blue-950/60'
                  : 'text-slate-300 hover:text-white hover:bg-slate-800/60'
              }`}
            >
              <IconComp className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Prominent Wazuh Connection Banner */}
      <div
        className={`px-4 py-3 rounded-xl border flex flex-wrap items-center justify-between gap-3 ${
          isWazuhConnected
            ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
            : 'bg-amber-950/30 border-amber-500/40 text-amber-200'
        }`}
      >
        <div className="flex items-center gap-3">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <div className="text-xs font-mono">
            <span className="font-bold">{wazuhDisplayStatus}</span> —{' '}
            {overviewData?.integrations?.wazuh?.message ||
              'Real endpoint alerts require a live Wazuh Indexer connection; zero fake alerts are fabricated.'}
          </div>
        </div>
        <span className="text-[11px] font-mono px-2.5 py-0.5 rounded bg-black/40 border border-slate-700">
          PostgreSQL + SQLAlchemy ORM
        </span>
      </div>

      {globalError && (
        <div className="clay-card p-4 rounded-xl bg-rose-950/60 border border-rose-500/40 text-xs font-mono text-rose-200 flex items-center justify-between">
          <span>{globalError}</span>
          <button
            type="button"
            onClick={() => setGlobalError('')}
            className="liquid-glass text-rose-300 underline ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      {globalSuccess && (
        <div className="clay-card p-4 rounded-xl bg-emerald-950/60 border border-emerald-500/40 text-xs font-mono text-emerald-200 flex items-center justify-between">
          <span>{globalSuccess}</span>
          <button
            type="button"
            onClick={() => setGlobalSuccess('')}
            className="liquid-glass text-emerald-300 underline ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB A: SECURITY OVERVIEW                                          */}
      {/* ================================================================= */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* TopKPI Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800">
              <div className="text-[11px] font-mono uppercase text-slate-400">Overall Posture</div>
              <div className="text-2xl font-bold font-mono text-sky-400 mt-1">
                {overviewData?.overall_security_posture?.risk_level || 'LOW'} RISK
              </div>
              <div className="text-xs font-mono text-slate-400 mt-1">
                Risk Score: {overviewData?.overall_security_posture?.risk_score ?? 10} / 100
              </div>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800">
              <div className="text-[11px] font-mono uppercase text-slate-400">Active Assets</div>
              <div className="text-2xl font-bold font-mono text-white mt-1">
                {overviewData?.active_assets_count ?? 0}
              </div>
              <div className="text-xs font-mono text-sky-400 mt-1">Authorized Inventory</div>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800">
              <div className="text-[11px] font-mono uppercase text-slate-400">Recent Assessments</div>
              <div className="text-2xl font-bold font-mono text-white mt-1">
                {overviewData?.recent_assessments_count ?? 0}
              </div>
              <div className="text-xs font-mono text-slate-400 mt-1">Nmap Scan Jobs</div>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-rose-950/20 border border-rose-500/40">
              <div className="text-[11px] font-mono uppercase text-rose-300">Critical Findings</div>
              <div className="text-2xl font-bold font-mono text-rose-400 mt-1">
                {overviewData?.overall_security_posture?.critical_findings ?? 0}
              </div>
              <div className="text-xs font-mono text-rose-300/80 mt-1">Immediate Action</div>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-amber-950/20 border border-amber-500/40">
              <div className="text-[11px] font-mono uppercase text-amber-300">High-Risk Findings</div>
              <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
                {overviewData?.overall_security_posture?.high_risk_findings ?? 0}
              </div>
              <div className="text-xs font-mono text-amber-300/80 mt-1">Prioritized Review</div>
            </div>
          </div>

          {/* 4 Modular Tool Integration Status Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase text-sky-400">1. Nmap Scanner</span>
                <Server className="w-4 h-4 text-sky-400" />
              </div>
              <div className="text-sm font-mono font-bold text-white">
                {overviewData?.integrations?.nmap?.status || 'DISABLED_BY_POLICY'}
              </div>
              <p className="text-xs text-slate-400">
                {overviewData?.integrations?.nmap?.status_label ||
                  'Disabled by default until NMAP_ENABLED=true.'}
              </p>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase text-sky-400">2. TShark Sensor</span>
                <Terminal className="w-4 h-4 text-sky-400" />
              </div>
              <div className="text-sm font-mono font-bold text-white">
                {overviewData?.integrations?.tshark?.online_status || 'OFFLINE'}
              </div>
              <p className="text-xs text-slate-400">
                {overviewData?.integrations?.tshark?.status_label ||
                  'Monitoring sensor not connected.'}
              </p>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase text-sky-400">3. Wazuh SIEM/XDR</span>
                <ShieldAlert className="w-4 h-4 text-amber-400" />
              </div>
              <div
                className={`text-sm font-mono font-bold ${
                  isWazuhConnected ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {wazuhDisplayStatus}
              </div>
              <p className="text-xs text-slate-400">
                Manager: {overviewData?.integrations?.wazuh?.manager?.status || 'NOT_CONFIGURED'} |
                Indexer: {overviewData?.integrations?.wazuh?.indexer?.status || 'NOT_CONFIGURED'}
              </p>
            </div>

            <div className="clay-card p-5 rounded-2xl bg-[#080F23] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase text-sky-400">4. Google Gemini AI</span>
                <Sparkles className="w-4 h-4 text-sky-400" />
              </div>
              <div className="text-sm font-mono font-bold text-white">
                {overviewData?.integrations?.gemini?.status || 'API_KEY_NOT_CONFIGURED'}
              </div>
              <p className="text-xs text-slate-400">
                {overviewData?.integrations?.gemini?.status_label ||
                  'Configure GEMINI_API_KEY in backend .env'}
              </p>
            </div>
          </div>

          {/* Active Assets & Recent Assessments Tables */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-bold text-white">Authorized Active Assets</h2>
                <button
                  type="button"
                  onClick={() => setActiveTab('network-assessment')}
                  className="liquid-glass text-xs font-mono text-sky-400 hover:text-sky-300"
                >
                  Open Network Assessment →
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 uppercase">
                      <th className="py-2 px-2">Hostname / IP</th>
                      <th className="py-2 px-2">OS</th>
                      <th className="py-2 px-2">Open Ports</th>
                      <th className="py-2 px-2">Exposure</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(overviewData?.active_assets || []).map((asset: any) => (
                      <tr key={asset.asset_id}>
                        <td className="py-2.5 px-2 text-white">
                          <div>{asset.hostname}</div>
                          <div className="text-[10px] text-sky-400">{asset.ip_address}</div>
                        </td>
                        <td className="py-2.5 px-2 text-slate-300">{asset.os_family}</td>
                        <td className="py-2.5 px-2 text-slate-300">{asset.open_ports?.length || 0}</td>
                        <td className="py-2.5 px-2">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] border ${
                              asset.exposure_level === 'CRITICAL'
                                ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                                : asset.exposure_level === 'HIGH'
                                ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                                : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            }`}
                          >
                            {asset.exposure_level}
                          </span>
                        </td>
                      </tr>
                    ))}
                    {(!overviewData?.active_assets || overviewData.active_assets.length === 0) && (
                      <tr>
                        <td colSpan={4} className="py-6 text-center text-slate-400">
                          No assets discovered yet. Run an authorized Nmap scan in Tab B to populate inventory.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-bold text-white">Recent Security Assessments</h2>
                <button
                  type="button"
                  onClick={() => setActiveTab('ai-analyst')}
                  className="liquid-glass text-xs font-mono text-sky-400 hover:text-sky-300"
                >
                  Open AI Security Analyst →
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 uppercase">
                      <th className="py-2 px-2">Scan ID</th>
                      <th className="py-2 px-2">Profile</th>
                      <th className="py-2 px-2">Status</th>
                      <th className="py-2 px-2">Hosts / Ports</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(overviewData?.recent_assessments || []).map((sc: any) => (
                      <tr key={sc.scan_id}>
                        <td className="py-2.5 px-2 text-sky-400">
                          {sc.scan_id}
                          {sc.is_demo && (
                            <span className="ml-1.5 px-1.5 py-0.5 text-[9px] rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                              DEMO
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-2 text-slate-300">{sc.profile}</td>
                        <td className="py-2.5 px-2 text-emerald-300">{sc.status}</td>
                        <td className="py-2.5 px-2 text-slate-300">
                          {sc.hosts_up} up / {sc.open_ports_count} ports
                        </td>
                      </tr>
                    ))}
                    {(!overviewData?.recent_assessments ||
                      overviewData.recent_assessments.length === 0) && (
                      <tr>
                        <td colSpan={4} className="py-6 text-center text-slate-400">
                          No Nmap assessments recorded yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB B: NETWORK ASSESSMENT (NMAP)                                  */}
      {/* ================================================================= */}
      {activeTab === 'network-assessment' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Create Authorized Scan Form */}
            <div className="clay-card lg:col-span-5 p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-bold text-white">Create Authorized Nmap Scan</h2>
                  <p className="text-xs text-slate-400">
                    Restricted strictly to configured allowlists and conservative profiles
                  </p>
                </div>
                <span className="px-2.5 py-1 rounded text-[10px] font-mono bg-sky-500/10 text-sky-300 border border-sky-500/30">
                  {nmapStatus?.status || 'DISABLED_BY_POLICY'}
                </span>
              </div>

              <form onSubmit={handleCreateNmapScan} className="space-y-4 text-xs">
                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    1. Authorized Assessment Scope
                  </label>
                  <select
                    value={scanScopeId}
                    onChange={(e) => setScanScopeId(e.target.value)}
                    className="w-full px-3 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-white font-mono"
                  >
                    {scopesList.map((sc) => (
                      <option key={sc.scope_id} value={sc.scope_id}>
                        {sc.scope_id} — {sc.name} ({sc.target_cidr_allowlist?.join(', ')})
                      </option>
                    ))}
                    {scopesList.length === 0 && (
                      <option value="SCOPE-LAB-DEFAULT">
                        SCOPE-LAB-DEFAULT (127.0.0.1/32, 10.20.0.0/24)
                      </option>
                    )}
                  </select>
                </div>

                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    2. Conservative Scan Profile
                  </label>
                  <select
                    value={scanProfile}
                    onChange={(e) => setScanProfile(e.target.value)}
                    className="w-full px-3 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-white font-mono"
                  >
                    <option value="BASIC_DISCOVERY">
                      A. Basic Discovery (-sT -T3 --top-ports 20)
                    </option>
                    <option value="SERVICE_INVENTORY">
                      B. Service Inventory (-sT -sV --version-light --top-ports 100)
                    </option>
                    <option value="SECURITY_EXPOSURE_REVIEW">
                      C. Security Exposure Review (26 Key Admin, DB &amp; Cleartext Ports)
                    </option>
                  </select>
                </div>

                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    3. Approved Target IPs / CIDRs (Within Allowlist)
                  </label>
                  <input
                    type="text"
                    value={scanTargetsInput}
                    onChange={(e) => setScanTargetsInput(e.target.value)}
                    placeholder="127.0.0.1, 10.20.1.10, 10.20.1.25"
                    className="w-full px-3 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-white font-mono"
                  />
                  <div className="text-[11px] text-slate-400 mt-1 font-mono">
                    Allowed CIDRs: {nmapStatus?.allowed_cidrs?.join(', ') || '127.0.0.1/32, 10.20.0.0/16'}
                  </div>
                </div>

                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    4. Authorization Reference / Ticket
                  </label>
                  <input
                    type="text"
                    value={scanAuthRef}
                    onChange={(e) => setScanAuthRef(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-white"
                  />
                </div>

                <label className="clay-card flex items-start gap-2.5 p-3 rounded-xl bg-[#050A18] border border-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={scanUseDemoXml}
                    onChange={(e) => setScanUseDemoXml(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="text-slate-300">
                    <strong className="text-amber-300">Controlled Lab Demo Scan Mode:</strong> Parse
                    controlled sample lab Nmap XML dataset (clearly labeled <code>DEMO</code>) if live{' '}
                    <code>nmap</code> binary or <code>NMAP_ENABLED=true</code> is not active.
                  </span>
                </label>

                <label className="clay-card flex items-start gap-2.5 p-3 rounded-xl bg-blue-950/20 border border-blue-500/40 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={scanOwnershipConfirmed}
                    onChange={(e) => setScanOwnershipConfirmed(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="text-slate-200">
                    <strong>Mandatory Authorization Confirmation:</strong> I confirm that I own these
                    target systems or hold explicit written authorization to perform this network
                    assessment.
                  </span>
                </label>

                <button
                  type="submit"
                  disabled={scanSubmitting}
                  className="liquid-glass w-full py-3 rounded-xl font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 flex items-center justify-center gap-2"
                >
                  <Play className="w-4 h-4" />
                  <span>
                    {scanSubmitting ? 'Queueing Background Scan...' : 'Start Authorized Network Scan'}
                  </span>
                </button>
              </form>
            </div>

            {/* Scan Progress & Results Viewer */}
            <div className="clay-card lg:col-span-7 p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-bold text-white">
                    Scan Progress &amp; Discovered Service Inventory
                  </h2>
                  <p className="text-xs text-slate-400">
                    Select any scan job to inspect parsed XML host, port, service version, and exposure records
                  </p>
                </div>
                <select
                  value={selectedScan?.scan_id || ''}
                  onChange={(e) => {
                    const found = scansList.find((s) => s.scan_id === e.target.value);
                    if (found) setSelectedScan(found);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-[#050A18] border border-slate-700 text-xs font-mono text-sky-300"
                >
                  {scansList.map((s) => (
                    <option key={s.scan_id} value={s.scan_id}>
                      {s.scan_id} ({s.profile} — {s.status})
                    </option>
                  ))}
                  {scansList.length === 0 && <option value="">No scans executed yet</option>}
                </select>
              </div>

              {selectedScan ? (
                <div className="space-y-4">
                  {/* Progress Bar */}
                  <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-sky-400 font-bold">
                        {selectedScan.scan_id} // {selectedScan.profile}{' '}
                        {selectedScan.is_demo ? '[DEMO XML]' : '[LIVE NMAP]'}
                      </span>
                      <span className="text-emerald-300">
                        {selectedScan.status} ({selectedScan.progress_pct}%)
                      </span>
                    </div>
                    <div className="w-full h-2.5 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-sky-400 to-blue-500 transition-all duration-300"
                        style={{ width: `${selectedScan.progress_pct || 0}%` }}
                      />
                    </div>
                    <div className="text-xs text-slate-300 font-mono">
                      {selectedScan.status_message}
                    </div>
                  </div>

                  {/* Discovered Hosts & Ports */}
                  <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
                    {(selectedScan.results || []).map((host: any) => (
                      <div
                        key={host.result_id}
                        className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="text-sm font-bold text-white font-mono">
                              {host.hostname} ({host.host_ip})
                            </span>
                            <span className="ml-2 text-xs font-mono text-slate-400">
                              OS: {host.os_detected}
                            </span>
                          </div>
                          <span
                            className={`px-2.5 py-0.5 rounded text-[10px] font-mono border ${
                              host.risk_level === 'CRITICAL'
                                ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                                : host.risk_level === 'HIGH'
                                ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                                : 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                            }`}
                          >
                            EXPOSURE: {host.risk_level}
                          </span>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                          {(host.ports || []).map((p: any) => (
                            <div
                              key={`${host.host_ip}-${p.port}`}
                              className="p-2 rounded bg-slate-900/90 border border-slate-800 flex items-center justify-between"
                            >
                              <span className="text-sky-400">
                                {p.port}/{p.protocol} ({p.service})
                              </span>
                              <span className="text-slate-300 truncate max-w-[180px]">
                                {p.banner}
                              </span>
                            </div>
                          ))}
                        </div>

                        {host.exposure_flags && host.exposure_flags.length > 0 && (
                          <div className="space-y-1 pt-1 border-t border-slate-800/80">
                            {host.exposure_flags.map((fl: any, i: number) => (
                              <div key={i} className="text-[11px] font-mono text-amber-300">
                                ⚠ [{fl.severity}] Port {fl.port} ({fl.flag}): {fl.reason}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="p-10 text-center text-xs font-mono text-slate-400">
                  No Nmap scan selected. Create an authorized scan on the left to inspect discovered hosts and services.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB C: NETWORK MONITORING (TSHARK SENSOR)                         */}
      {/* ================================================================= */}
      {activeTab === 'network-monitoring' && (
        <div className="space-y-6">
          <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-xs font-mono uppercase text-sky-400">
                LOCAL TSHARK PASSIVE SENSOR ARCHITECTURE
              </div>
              <h2 className="text-lg font-bold text-white mt-0.5">
                {telemetryData?.sensor?.status_label || 'Monitoring sensor not connected.'}
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Collects privacy-conscious flow metadata only (Timestamp, Protocol, Src/Dst IP &amp; Port,
                Packets, Bytes, Flow Duration, DNS Query/RCode). Zero packet payloads or credentials.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={handleSeedDemoTelemetry}
                className="liquid-glass px-4 py-2 rounded-xl text-xs font-mono bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/40"
              >
                Load Labeled Demo Telemetry
              </button>
            </div>
          </div>

          {/* Protocol Distribution */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {(telemetryData?.protocol_stats || []).map((st: any) => (
              <div
                key={st.protocol}
                className="clay-card p-4 rounded-xl bg-[#080F23] border border-slate-800 font-mono"
              >
                <div className="text-xs text-sky-400">{st.protocol}</div>
                <div className="text-xl font-bold text-white mt-1">
                  {st.total_packets.toLocaleString()} pkts
                </div>
                <div className="text-xs text-slate-400 mt-0.5">
                  {st.total_bytes.toLocaleString()} bytes
                </div>
              </div>
            ))}
          </div>

          {/* Flow Metadata Table */}
          <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
            <h3 className="text-base font-bold text-white">
              Recent Sanitized Traffic Metadata &amp; DNS Observations
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase">
                    <th className="py-2.5 px-3">Timestamp (UTC)</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Source → Destination</th>
                    <th className="py-2.5 px-3">Packets / Bytes</th>
                    <th className="py-2.5 px-3">Flow Duration</th>
                    <th className="py-2.5 px-3">DNS / Status Metadata</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(telemetryData?.recent_telemetry || []).map((ev: any) => (
                    <tr key={ev.id}>
                      <td className="py-2.5 px-3 text-slate-400">
                        {ev.captured_at?.slice(0, 19).replace('T', ' ')}
                        {ev.is_demo && (
                          <span className="ml-1.5 px-1.5 py-0.5 text-[9px] rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                            DEMO
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-sky-400 font-bold">{ev.protocol}</td>
                      <td className="py-2.5 px-3 text-white">
                        {ev.src_ip}
                        {ev.src_port ? `:${ev.src_port}` : ''} → {ev.dst_ip}
                        {ev.dst_port ? `:${ev.dst_port}` : ''}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">
                        {ev.packet_count} pkt / {ev.byte_count} B
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{ev.flow_duration_ms ?? 0} ms</td>
                      <td className="py-2.5 px-3 text-amber-300">
                        {ev.dns_query
                          ? `DNS: ${ev.dns_query} (${ev.dns_rcode || 'NOERROR'})`
                          : ev.connection_status || 'OBSERVED'}
                      </td>
                    </tr>
                  ))}
                  {(!telemetryData?.recent_telemetry ||
                    telemetryData.recent_telemetry.length === 0) && (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-400">
                        No live TShark telemetry ingested yet. Connect sensor/cyvanta_tshark_sensor.py or click
                        &ldquo;Load Labeled Demo Telemetry&rdquo; above.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB D: ENDPOINT SECURITY (WAZUH)                                  */}
      {/* ================================================================= */}
      {activeTab === 'endpoint-security' && (
        <div className="space-y-6">
          {/* Wazuh Status Banner */}
          <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="text-xs font-mono uppercase text-sky-400">
                  TWO-TIER WAZUH 4.X SIEM / XDR INTEGRATION
                </div>
                <h2
                  className={`text-2xl font-bold font-mono mt-1 ${
                    wazuhPageData?.wazuh?.connected ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {wazuhPageData?.display_status || 'WAZUH NOT CONNECTED'}
                </h2>
                <p className="text-xs text-slate-300 mt-1">{wazuhPageData?.wazuh?.message}</p>
              </div>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleTestWazuhConnection}
                  disabled={wazuhTesting}
                  className="liquid-glass px-4 py-2 rounded-xl text-xs font-mono bg-blue-600 hover:bg-blue-500 text-white"
                >
                  {wazuhTesting ? 'Testing Wazuh...' : 'Test Wazuh Connection'}
                </button>
                <button
                  type="button"
                  onClick={handleSeedDemoWazuh}
                  className="liquid-glass px-4 py-2 rounded-xl text-xs font-mono bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/40"
                >
                  Load Labeled Demo Alerts
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
              <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1">
                <div className="text-slate-400">WAZUH MANAGER API (Agent Inventory &amp; Status)</div>
                <div className="text-white font-bold">
                  Status: {wazuhPageData?.wazuh?.manager?.status || 'NOT_CONFIGURED'}
                </div>
                <div className="text-slate-400">
                  Active Agents: {wazuhPageData?.wazuh?.manager?.agent_summary?.active ?? 0} / Total:{' '}
                  {wazuhPageData?.wazuh?.manager?.agent_summary?.total ?? 0}
                </div>
              </div>
              <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1">
                <div className="text-slate-400">WAZUH INDEXER API (wazuh-alerts*/_search)</div>
                <div className="text-white font-bold">
                  Status: {wazuhPageData?.wazuh?.indexer?.status || 'NOT_CONFIGURED'}
                </div>
                <div className="text-slate-400">
                  Index Pattern: {wazuhPageData?.wazuh?.indexer?.index_pattern || 'wazuh-alerts*'}
                </div>
              </div>
            </div>
          </div>

          {/* Alerts Table */}
          <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <h3 className="text-base font-bold text-white">Endpoint Security Alerts</h3>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={wazuhSearchQuery}
                  onChange={(e) => setWazuhSearchQuery(e.target.value)}
                  placeholder="Search rule ID, agent, MITRE..."
                  className="px-3 py-1.5 rounded-lg bg-[#050A18] border border-slate-700 text-xs text-white"
                />
                {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setWazuhSeverityFilter(sev)}
                    className={`liquid-glass px-2.5 py-1 rounded text-xs font-mono border ${
                      wazuhSeverityFilter === sev
                        ? 'bg-blue-600 text-white border-blue-500'
                        : 'bg-[#050A18] text-slate-400 border-slate-800'
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase">
                    <th className="py-2.5 px-3">Alert / Rule ID</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Timestamp</th>
                    <th className="py-2.5 px-3">Agent</th>
                    <th className="py-2.5 px-3">MITRE ATT&amp;CK</th>
                    <th className="py-2.5 px-3">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(wazuhPageData?.alerts || []).map((al: any) => (
                    <tr key={al.alert_id}>
                      <td className="py-3 px-3 text-sky-400">
                        <div>{al.alert_id}</div>
                        <div className="text-[10px] text-slate-500">Rule: {al.rule_id}</div>
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] border ${
                            al.severity === 'CRITICAL'
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                              : al.severity === 'HIGH'
                              ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                              : 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                          }`}
                        >
                          {al.severity} (L{al.severity_level})
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-400">
                        {al.event_timestamp?.slice(0, 19).replace('T', ' ')}
                      </td>
                      <td className="py-3 px-3 text-white">
                        {al.agent_name} {al.agent_ip ? `(${al.agent_ip})` : ''}
                      </td>
                      <td className="py-3 px-3 text-sky-300">{al.mitre_technique}</td>
                      <td className="py-3 px-3 text-slate-300">{al.description}</td>
                    </tr>
                  ))}
                  {(!wazuhPageData?.alerts || wazuhPageData.alerts.length === 0) && (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-400">
                        WAZUH NOT CONNECTED — No alerts in PostgreSQL. Connect Wazuh Indexer or load labeled
                        demo alerts for evaluation.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB E: AI SECURITY ANALYST (GOOGLE GEMINI)                        */}
      {/* ================================================================= */}
      {activeTab === 'ai-analyst' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: Prepare & Approve Data for AI Analysis */}
            <div className="clay-card lg:col-span-5 p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-5">
              <div>
                <div className="text-xs font-mono uppercase text-sky-400">
                  GOOGLE GEMINI AI SECURITY ANALYST
                </div>
                <h2 className="text-lg font-bold text-white mt-0.5">
                  1. Prepare &amp; Approve Evidence
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  GEMINI_API_KEY is stored strictly in backend environment variables. All telemetry is
                  sanitized and requires analyst approval before AI submission.
                </p>
              </div>

              <form onSubmit={handlePrepareAiEvidence} className="space-y-3.5 text-xs">
                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    Assessment Title
                  </label>
                  <input
                    type="text"
                    value={aiTitleInput}
                    onChange={(e) => setAiTitleInput(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-white"
                  />
                </div>

                <div>
                  <label className="block font-mono uppercase text-slate-300 mb-1">
                    Select Completed Nmap Scan
                  </label>
                  <select
                    value={aiSelectedScanId}
                    onChange={(e) => setAiSelectedScanId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-white font-mono"
                  >
                    <option value="">Latest Completed Scan</option>
                    {scansList.map((s) => (
                      <option key={s.scan_id} value={s.scan_id}>
                        {s.scan_id} ({s.profile} — {s.hosts_up} hosts up)
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-3 gap-2 font-mono">
                  <label className="p-2.5 rounded-lg bg-[#050A18] border border-slate-800 flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={aiIncludeNmap}
                      onChange={(e) => setAiIncludeNmap(e.target.checked)}
                    />
                    <span>Nmap</span>
                  </label>
                  <label className="p-2.5 rounded-lg bg-[#050A18] border border-slate-800 flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={aiIncludeTshark}
                      onChange={(e) => setAiIncludeTshark(e.target.checked)}
                    />
                    <span>TShark</span>
                  </label>
                  <label className="p-2.5 rounded-lg bg-[#050A18] border border-slate-800 flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={aiIncludeWazuh}
                      onChange={(e) => setAiIncludeWazuh(e.target.checked)}
                    />
                    <span>Wazuh</span>
                  </label>
                </div>

                <button
                  type="submit"
                  disabled={aiLoading}
                  className="liquid-glass w-full py-2.5 rounded-xl font-semibold text-sky-200 bg-slate-900 hover:bg-slate-800 border border-sky-500/40"
                >
                  Step 1: Prepare Sanitized Evidence Bundle
                </button>
              </form>

              {selectedAiJob && (
                <div className="pt-4 border-t border-slate-800 space-y-3 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-sky-400">
                      Sanitized Bundle: {selectedAiJob.analysis_id}
                    </span>
                    <span className="text-amber-300">{selectedAiJob.status}</span>
                  </div>

                  <pre className="p-3 rounded-xl bg-[#050A18] border border-slate-800 text-[11px] font-mono text-slate-300 max-h-48 overflow-y-auto">
                    {JSON.stringify(selectedAiJob.sanitized_evidence, null, 2)}
                  </pre>

                  <label className="clay-card flex items-start gap-2.5 p-3 rounded-xl bg-emerald-950/20 border border-emerald-500/40 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={aiApproveChecked}
                      onChange={(e) => setAiApproveChecked(e.target.checked)}
                      className="mt-0.5"
                    />
                    <span className="text-slate-200">
                      <strong>Approve Sanitized Data for AI Analysis:</strong> I have reviewed the
                      sanitized evidence above and confirm it contains no credentials or private
                      payloads.
                    </span>
                  </label>

                  <button
                    type="button"
                    onClick={handleApproveAndRunGemini}
                    disabled={aiLoading}
                    className="liquid-glass w-full py-3 rounded-xl font-semibold text-white bg-blue-600 hover:bg-blue-500 flex items-center justify-center gap-2"
                  >
                    <Sparkles className="w-4 h-4" />
                    <span>
                      {aiLoading
                        ? 'Running AI Security Analysis...'
                        : 'Step 2: Approve & Run Gemini Analysis'}
                    </span>
                  </button>
                </div>
              )}
            </div>

            {/* Right Column: Generated AI Findings & Follow-Up Q&A */}
            <div className="clay-card lg:col-span-7 p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-bold text-white">
                    Evidence-Backed AI Findings &amp; Analyst Q&amp;A
                  </h2>
                  <p className="text-xs text-slate-400">
                    Every finding references actual collected evidence and distinguishes Observed Facts from Hypotheses
                  </p>
                </div>
                <select
                  value={selectedAiJob?.analysis_id || ''}
                  onChange={(e) => {
                    const found = aiAnalysesList.find((x) => x.analysis_id === e.target.value);
                    if (found) setSelectedAiJob(found);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-[#050A18] border border-slate-700 text-xs font-mono text-sky-300"
                >
                  {aiAnalysesList.map((a) => (
                    <option key={a.analysis_id} value={a.analysis_id}>
                      {a.analysis_id} ({a.overall_risk_level} — {a.status})
                    </option>
                  ))}
                </select>
              </div>

              {selectedAiJob && selectedAiJob.status === 'COMPLETED' ? (
                <div className="space-y-4">
                  <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-sky-400 font-bold">
                        OVERALL RISK: {selectedAiJob.overall_risk_level} (Score:{' '}
                        {selectedAiJob.overall_risk_score}/100)
                      </span>
                      <span className="text-slate-400">Engine: {selectedAiJob.ai_provider}</span>
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">
                      {selectedAiJob.executive_summary}
                    </p>
                  </div>

                  {/* Findings List */}
                  <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1">
                    {(selectedAiJob.findings || []).map((f: any) => (
                      <div
                        key={f.finding_id}
                        className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-bold text-white text-sm">{f.title}</span>
                          <div className="flex items-center gap-1.5 font-mono text-[10px]">
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                              {f.finding_classification}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded border ${
                                f.severity === 'CRITICAL'
                                  ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                                  : f.severity === 'HIGH'
                                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                                  : 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                              }`}
                            >
                              {f.severity}
                            </span>
                          </div>
                        </div>

                        <div className="font-mono text-[11px] text-sky-400">
                          Asset: {f.affected_asset} | MITRE: {f.mitre_technique} | Confidence:{' '}
                          {f.confidence_level}
                        </div>

                        <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800 font-mono text-[11px] text-emerald-300">
                          Evidence: {f.evidence_from_scan}
                        </div>

                        <p className="text-slate-300">{f.explanation}</p>
                        <p className="text-slate-400">
                          <strong className="text-slate-200">Business Impact:</strong>{' '}
                          {f.business_impact}
                        </p>
                        <p className="text-sky-300">
                          <strong>Recommended Remediation:</strong> {f.recommended_remediation}
                        </p>
                      </div>
                    ))}
                  </div>

                  {/* Follow-Up Analyst Q&A */}
                  <div className="pt-4 border-t border-slate-800 space-y-3">
                    <h3 className="text-sm font-bold text-white">
                      Ask Follow-Up Questions About This Assessment Evidence
                    </h3>
                    <form onSubmit={handleAskFollowup} className="flex gap-2">
                      <input
                        type="text"
                        value={followupQuestion}
                        onChange={(e) => setFollowupQuestion(e.target.value)}
                        placeholder="e.g., Which host has exposed Redis or SMB ports and how should we remediate it?"
                        className="flex-1 px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-xs text-white"
                      />
                      <button
                        type="submit"
                        disabled={followupLoading}
                        className="liquid-glass px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white flex items-center gap-1.5"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>Ask</span>
                      </button>
                    </form>

                    {(selectedAiJob.qa_history || []).map((qa: any, idx: number) => (
                      <div
                        key={idx}
                        className="clay-card p-3 rounded-xl bg-[#050A18] border border-slate-800 text-xs space-y-1.5"
                      >
                        <div className="font-mono text-sky-400">Q: {qa.question}</div>
                        <div className="text-slate-200 whitespace-pre-line">{qa.answer}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="p-10 text-center text-xs font-mono text-slate-400">
                  Prepare and approve an evidence bundle on the left to generate structured AI findings.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB F: SECURITY REPORTS & PDF EXPORT                              */}
      {/* ================================================================= */}
      {activeTab === 'reports' && (
        <div className="space-y-6">
          {/* Top Bar: Generate Report & Compare Assessments */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <form
              onSubmit={handleGenerateReport}
              className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-4"
            >
              <h2 className="text-base font-bold text-white">
                Generate 11-Section Security Assessment Report
              </h2>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  value={reportTitleInput}
                  onChange={(e) => setReportTitleInput(e.target.value)}
                  className="flex-1 px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-xs text-white"
                />
                <button
                  type="submit"
                  disabled={reportGenerating}
                  className="liquid-glass px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white shrink-0"
                >
                  {reportGenerating ? 'Generating...' : 'Build New Report'}
                </button>
              </div>
            </form>

            <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-bold text-white">Compare Assessments Over Time</h2>
                <GitCompare className="w-4 h-4 text-sky-400" />
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs font-mono">
                <select
                  value={compareBaseId}
                  onChange={(e) => setCompareBaseId(e.target.value)}
                  className="px-2.5 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-slate-200"
                >
                  <option value="">Select Base Report</option>
                  {reportsList.map((r) => (
                    <option key={r.report_id} value={r.report_id}>
                      {r.report_id} (Score {r.risk_score})
                    </option>
                  ))}
                </select>
                <select
                  value={compareTargetId}
                  onChange={(e) => setCompareTargetId(e.target.value)}
                  className="px-2.5 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-slate-200"
                >
                  <option value="">Select Target Report</option>
                  {reportsList.map((r) => (
                    <option key={r.report_id} value={r.report_id}>
                      {r.report_id} (Score {r.risk_score})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleCompareReports}
                  className="liquid-glass px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-sky-300 border border-sky-500/30"
                >
                  Compare Delta
                </button>
              </div>
              {comparisonResult && (
                <div className="clay-card p-3 rounded-xl bg-[#050A18] border border-slate-800 text-xs font-mono text-slate-300">
                  Trend: <strong className="text-sky-400">{comparisonResult.posture_trend}</strong> |
                  Base Score: {comparisonResult.base_risk_score} → Target Score:{' '}
                  {comparisonResult.target_risk_score} (Delta:{' '}
                  {comparisonResult.risk_score_delta > 0
                    ? `+${comparisonResult.risk_score_delta}`
                    : comparisonResult.risk_score_delta}
                  )
                </div>
              )}
            </div>
          </div>

          {/* Report Viewer & PDF Export */}
          {selectedReport ? (
            <div className="clay-card p-6 rounded-2xl bg-[#080F23] border border-slate-800 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="text-xs font-mono text-sky-400">
                    REPORT ID: {selectedReport.report_id} | SCAN: {selectedReport.scan_id || 'N/A'} |
                    MODE: {selectedReport.monitoring_data_mode} | AI-ASSISTED:{' '}
                    {selectedReport.ai_assisted ? 'YES' : 'NO'}
                  </div>
                  <h3 className="text-xl font-bold text-white mt-1">{selectedReport.title}</h3>
                </div>
                <div className="flex items-center gap-3">
                  <select
                    value={selectedReport.report_id}
                    onChange={(e) => {
                      const r = reportsList.find((x) => x.report_id === e.target.value);
                      if (r) setSelectedReport(r);
                    }}
                    className="px-3 py-2 rounded-lg bg-[#050A18] border border-slate-700 text-xs font-mono text-slate-200"
                  >
                    {reportsList.map((r) => (
                      <option key={r.report_id} value={r.report_id}>
                        {r.report_id} — {r.overall_posture}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() => handleDownloadReportPdf(selectedReport.report_id)}
                    className="liquid-glass inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
                  >
                    <Download className="w-4 h-4" />
                    <span>Export PDF Report</span>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1.5">
                  <div className="font-mono text-sky-400 uppercase">1. Executive Summary</div>
                  <p className="text-slate-300 leading-relaxed">
                    {selectedReport.sections?.['1_executive_summary']}
                  </p>
                </div>
                <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1.5">
                  <div className="font-mono text-sky-400 uppercase">
                    4–6. Domain Security Summaries
                  </div>
                  <p className="text-slate-300">
                    <strong>Network Exposure:</strong>{' '}
                    {selectedReport.sections?.['4_network_exposure_analysis']}
                  </p>
                  <p className="text-slate-300">
                    <strong>Traffic Metadata:</strong>{' '}
                    {selectedReport.sections?.['5_network_traffic_analysis']}
                  </p>
                  <p className="text-slate-300">
                    <strong>Endpoint Security:</strong>{' '}
                    {selectedReport.sections?.['6_endpoint_security_findings']}
                  </p>
                </div>
              </div>

              <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1.5 text-xs">
                <div className="font-mono text-sky-400 uppercase">11. Assessment Limitations</div>
                <p className="text-slate-400">
                  {selectedReport.sections?.['11_assessment_limitations']}
                </p>
              </div>
            </div>
          ) : (
            <div className="clay-card p-10 rounded-2xl bg-[#080F23] border border-slate-800 text-center text-xs font-mono text-slate-400">
              No security reports generated yet. Click &ldquo;Build New Report&rdquo; above to compile an 11-section report and export it as PDF.
            </div>
          )}
        </div>
      )}
    </main>
  );
};
