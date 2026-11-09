import React, { useState, useEffect, useCallback, useRef } from 'react';
import AuroraBackdrop from './components/AuroraBackdrop';
import CyberMorph from './components/CyberMorph';
import VaultRings from './components/VaultRings';
import MatrixRain from './components/MatrixRain';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Activity,
  Terminal,
  Lock,
  Server,
  Users,
  Code2,
  FileSearch,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Menu,
  X,
  Mail,
  MapPin,
  Clock,
  ArrowRight,
  ArrowUpRight,
  Layers,
  Cpu,
  Building2,
  Landmark,
  GraduationCap,
  Briefcase,
  Search,
  Check,
  Info,
  RefreshCw,
  Radio,
  LogOut,
  KeyRound,
  Wifi,
  WifiOff,
  Eye,
  EyeOff,
} from 'lucide-react';
import { SOCPlatformView } from './components/SOCPlatformView';

// ---------------------------------------------------------------------------
// Types & Data Models
// ---------------------------------------------------------------------------

interface ServiceItem {
  id: string;
  code: string;
  title: string;
  shortDesc: string;
  overview: string;
  icon: React.ComponentType<{ className?: string }>;
  availability: 'Available Now' | 'Resource-Dependent';
  availabilityNote?: string;
  capabilities: string[];
  deliverables: string[];
  idealFor: string[];
}

interface ApproachStep {
  number: string;
  title: string;
  subtitle: string;
  description: string;
  keyActivities: string[];
  outcome: string;
}

interface TechItem {
  name: string;
  category: 'SIEM & Monitoring' | 'Detection & Frameworks' | 'Systems & Infrastructure' | 'Engineering & Automation';
  role: string;
  description: string;
  usageStatus: 'Core Focus' | 'Planned Integration';
}

interface ContactInquiryRecord {
  id: number;
  inquiry_id: string;
  full_name: string;
  company_name: string;
  business_email: string;
  service_of_interest: string;
  message: string;
  status: 'NEW' | 'IN_REVIEW' | 'RESOLVED' | 'ARCHIVED';
  admin_notes: string | null;
  created_at: string;
  updated_at: string;
}

interface SecurityAlertRecord {
  id: number;
  alert_id: string;
  source: 'WAZUH' | 'SENSOR' | 'DEMO';
  rule_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  severity_level: number;
  agent_name: string;
  agent_ip: string;
  mitre_technique: string;
  description: string;
  is_demo: boolean;
  event_timestamp: string;
}

interface SensorRecord {
  id: number;
  sensor_id: string;
  name: string;
  sensor_type: string;
  network_scope: string;
  interface_name: string;
  status: 'CONNECTED' | 'DISCONNECTED';
  online_status?: 'ONLINE' | 'OFFLINE';
  is_enabled: boolean;
  is_online?: boolean;
  heartbeat_age_seconds?: number | null;
  packets_processed: number;
  last_heartbeat_at: string | null;
  last_event_at?: string | null;
}

interface NetworkTelemetryRecord {
  id: number;
  sensor_id: string;
  protocol: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  packet_count: number;
  byte_count: number;
  captured_at: string;
}

interface ActivityLogRecord {
  id: number;
  actor: string;
  action: string;
  category: string;
  target: string | null;
  status: string;
  details: string;
  created_at: string;
}

interface WazuhAgentSummary {
  total: number;
  active: number;
  disconnected: number;
  pending: number;
  never_connected: number;
  agents: {
    id: string;
    name: string;
    ip: string;
    status: string;
    os: string;
    last_keepalive?: string | null;
  }[];
}

interface SOCDashboardResponse {
  live_security_source_connected: boolean;
  alerts_are_demo?: boolean;
  banner_notice: string;
  wazuh: {
    connected: boolean;
    configured: boolean;
    manager_connected?: boolean;
    indexer_connected?: boolean;
    status: string;
    verify_ssl?: boolean;
    message: string;
    missing_env_vars: string[];
    api_url_masked: string | null;
    indexer_url_masked?: string | null;
    manager?: {
      configured: boolean;
      connected: boolean;
      status: string;
      api_url: string | null;
      message: string;
      agent_summary: WazuhAgentSummary;
    };
    indexer?: {
      configured: boolean;
      connected: boolean;
      status: string;
      api_url: string | null;
      index_pattern: string;
      message: string;
    };
    last_checked_at: string;
    last_successful_sync_at?: string | null;
  };
  sensor: {
    connected: boolean;
    sensor_enabled_env: boolean;
    status: string;
    online_status?: string;
    status_label: string;
    last_heartbeat_at?: string | null;
    last_event_at?: string | null;
    detail: string;
    sensors: SensorRecord[];
    protocol_stats: { protocol: string; total_packets: number; total_bytes: number; last_seen_at?: string }[];
    recent_telemetry?: NetworkTelemetryRecord[];
  };
  severity_summary: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
  total_alerts: number;
  filtered_count: number;
  alerts: SecurityAlertRecord[];
  network_protocol_stats: { protocol: string; total_packets: number; total_bytes: number; last_seen_at?: string }[];
  recent_network_telemetry?: NetworkTelemetryRecord[];
  timestamp: string;
}

interface AdminOverviewResponse {
  admin: {
    username: string;
    email: string;
    role: string;
  };
  metrics: {
    total_inquiries: number;
    new_inquiries: number;
    in_review_inquiries: number;
    resolved_inquiries: number;
    service_breakdown: { service: string; count: number }[];
  };
  monitoring_status: {
    wazuh: SOCDashboardResponse['wazuh'];
    sensor: SOCDashboardResponse['sensor'];
  };
  system_health: {
    database: {
      connected: boolean;
      engine: string;
      status: string;
    };
    api_status: string;
    websocket_clients: number;
    timestamp: string;
  };
  recent_activity: ActivityLogRecord[];
}

// ---------------------------------------------------------------------------
// Existing Website Content Data (Strictly Preserved)
// ---------------------------------------------------------------------------

const SERVICES_DATA: ServiceItem[] = [
  {
    id: 'security-assessment',
    code: 'SRV-01',
    title: 'Security Assessment',
    shortDesc: 'Structured evaluation of your infrastructure, access controls, and operational security posture.',
    overview:
      'Designed for organizations seeking a clear, honest baseline of their current security posture. We review foundational configurations, access governance, and backup resilience to identify practical risks before they can be exploited.',
    icon: FileSearch,
    availability: 'Available Now',
    capabilities: [
      'Security posture assessment',
      'Basic infrastructure review',
      'Access control review',
      'Backup and update practices',
      'Risk identification',
      'Actionable security recommendations'
    ],
    deliverables: [
      'Executive & Technical Posture Report',
      'Prioritized Risk Register (High / Medium / Low)',
      'Step-by-Step Remediation Roadmap'
    ],
    idealFor: [
      'SMBs establishing their first security baseline',
      'Growing technology teams preparing for partner due diligence',
      'Organizations reviewing hybrid or on-premise server setups'
    ]
  },
  {
    id: 'security-monitoring',
    code: 'SRV-02',
    title: 'Security Monitoring',
    shortDesc: 'Centralized log collection, endpoint visibility setup, and actionable alert prioritization.',
    overview:
      'You cannot defend what you cannot see. We help organizations establish foundational visibility across critical servers and endpoints by configuring open-standards log collection, host instrumentation, and tuned alerting workflows.',
    icon: Activity,
    availability: 'Available Now',
    availabilityNote:
      'Focused on monitoring architecture setup, log onboarding, and alert tuning. We do not claim 24/7 managed SOC staffing unless explicitly scoped.',
    capabilities: [
      'Security log collection',
      'Endpoint monitoring setup',
      'Suspicious activity detection',
      'Alert prioritization',
      'Monitoring recommendations'
    ],
    deliverables: [
      'Centralized Log Collection Architecture (e.g., Wazuh / Sysmon)',
      'Prioritized Alerting Ruleset with Reduced False Positives',
      'Internal Escalation & Triage Playbook'
    ],
    idealFor: [
      'IT teams lacking centralized visibility into Windows and Linux hosts',
      'Businesses moving beyond basic antivirus to host telemetry',
      'Organizations suffering from noisy, unprioritized system alerts'
    ]
  },
  {
    id: 'security-awareness',
    code: 'SRV-03',
    title: 'Security Awareness',
    shortDesc: 'Practical employee training focused on phishing defense, credential hygiene, and social engineering.',
    overview:
      'Human factors remain one of the most common entry points for business compromise. Our training programs replace dry compliance slides with realistic scenarios tailored to daily workflows in Central Asian organizations.',
    icon: Users,
    availability: 'Available Now',
    capabilities: [
      'Phishing awareness education',
      'Employee cybersecurity training',
      'Password and account security',
      'Social engineering awareness'
    ],
    deliverables: [
      'Interactive Staff Training Workshops (English / Uzbek / Russian options)',
      'Password Manager & MFA Adoption Guidelines',
      'Incident Reporting Quick-Reference Guides for Employees'
    ],
    idealFor: [
      'Finance, HR, and operations teams handling sensitive transactions',
      'Educational institutions and corporate staff onboarding programs',
      'Leadership teams strengthening organizational security culture'
    ]
  },
  {
    id: 'detection-engineering',
    code: 'SRV-04',
    title: 'Detection Engineering',
    shortDesc: 'Custom security detection rules, structured log analysis, and MITRE ATT&CK threat mapping.',
    overview:
      'Default monitoring rules often miss targeted adversary behaviors or overwhelm teams with noise. We engineer structured detection logic aligned with the MITRE ATT&CK framework and open formats such as Sigma.',
    icon: Code2,
    availability: 'Available Now',
    capabilities: [
      'Security detection rules',
      'Log analysis',
      'MITRE ATT&CK mapping',
      'Detection improvement'
    ],
    deliverables: [
      'Custom Sigma & SIEM Detection Rules',
      'MITRE ATT&CK Coverage Mapping Matrix',
      'Telemetry Gap Analysis & Log Enhancement Guide'
    ],
    idealFor: [
      'Fintech and technology companies with existing log pipelines',
      'Internal security teams looking to reduce alert fatigue',
      'Organizations aligning defenses against specific threat techniques'
    ]
  },
  {
    id: 'incident-response-consulting',
    code: 'SRV-05',
    title: 'Incident Response Consulting',
    shortDesc: 'Readiness planning, initial incident assessment, documentation, and structured recovery guidance.',
    overview:
      'Preparation and structured triage determine how quickly an organization recovers from a security event. We assist teams in building incident response plans, documenting events clearly, and structuring post-incident recovery.',
    icon: ShieldAlert,
    availability: 'Resource-Dependent',
    availabilityNote:
      'Important Notice: Advanced incident response services are provided only when qualified specialists and appropriate technical resources are available.',
    capabilities: [
      'Initial incident assessment',
      'Incident response planning',
      'Security incident documentation',
      'Recommendations for recovery'
    ],
    deliverables: [
      'Incident Response Plan (IRP) & Communication Playbooks',
      'Initial Triage & Event Timeline Documentation',
      'Post-Incident Hardening & Recovery Recommendations'
    ],
    idealFor: [
      'Organizations establishing formal incident readiness before an event',
      'IT teams requiring structured guidance on containment and recovery steps'
    ]
  }
];

const APPROACH_STEPS: ApproachStep[] = [
  {
    number: '01',
    title: 'Discover',
    subtitle: 'Infrastructure & Context Mapping',
    description: "Understand the client's infrastructure and security needs.",
    keyActivities: [
      'Map core business applications, endpoints, servers, and network boundaries',
      'Identify critical data assets, user roles, and operational workflows',
      'Align security priorities with practical business constraints and goals'
    ],
    outcome: 'Clear architectural inventory and scoped engagement objectives.'
  },
  {
    number: '02',
    title: 'Assess',
    subtitle: 'Weakness & Risk Identification',
    description: 'Identify potential security weaknesses and risks.',
    keyActivities: [
      'Review identity management, access privileges, and authentication controls',
      'Evaluate endpoint configurations, patch hygiene, and backup integrity',
      'Analyze existing logging coverage and visibility gaps across systems'
    ],
    outcome: 'Prioritized, plain-language risk assessment free of unnecessary jargon.'
  },
  {
    number: '03',
    title: 'Strengthen',
    subtitle: 'Defensive Hardening & Implementation',
    description: 'Recommend and implement appropriate security improvements.',
    keyActivities: [
      'Apply practical configuration hardening across Windows and Linux systems',
      'Deploy host telemetry, centralized log collection, and high-signal detection rules',
      'Deliver targeted employee security awareness and credential hygiene training'
    ],
    outcome: 'Measurably stronger security controls and reduced attack surface.'
  },
  {
    number: '04',
    title: 'Monitor',
    subtitle: 'Visibility & Continuous Improvement',
    description: 'Help maintain visibility and continuously improve security.',
    keyActivities: [
      'Tune detection rules using MITRE ATT&CK and Sigma as infrastructure evolves',
      'Review prioritized alerts and refine incident triage procedures',
      'Conduct periodic posture reviews to adapt to emerging threat patterns'
    ],
    outcome: 'Sustained operational visibility and resilient long-term security posture.'
  }
];

const TECH_STACK: TechItem[] = [
  {
    name: 'Wazuh',
    category: 'SIEM & Monitoring',
    role: 'Open Source XDR & SIEM Platform',
    description: 'Used for security log collection, file integrity monitoring, configuration assessment, and endpoint visibility.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'MITRE ATT&CK',
    category: 'Detection & Frameworks',
    role: 'Adversary Tactic & Technique Knowledge Base',
    description: 'Used to structure threat modeling, map defensive coverage gaps, and prioritize detection engineering.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Sigma',
    category: 'Detection & Frameworks',
    role: 'Generic Signature Format for SIEM Systems',
    description: 'Used to author portable, vendor-agnostic security detection rules across log analysis pipelines.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Sysmon',
    category: 'SIEM & Monitoring',
    role: 'Windows System Monitor Service',
    description: 'Provides granular host-level telemetry for process creation, network connections, and file modifications.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Linux',
    category: 'Systems & Infrastructure',
    role: 'Server Operating System & Hardening',
    description: 'Core environment for server security assessments, auditd telemetry, access control, and infrastructure hosting.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Python',
    category: 'Engineering & Automation',
    role: 'Security Scripting & Log Processing',
    description: 'Used for parsing security logs, automating posture checks, and developing future security automation tooling.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Microsoft Windows Security',
    category: 'Systems & Infrastructure',
    role: 'Endpoint & Active Directory Hardening',
    description: 'Focus area for workstation hardening, Event Log auditing, group policy review, and privilege management.',
    usageStatus: 'Core Focus'
  },
  {
    name: 'Docker',
    category: 'Engineering & Automation',
    role: 'Containerized Infrastructure & Deployment',
    description: 'Used for reproducible deployment of security monitoring stacks and reviewing containerized workloads.',
    usageStatus: 'Core Focus'
  }
];

const TARGET_SECTORS = [
  {
    title: 'Small & Medium-Sized Businesses',
    desc: 'Practical, right-sized security assessments and foundational defenses without enterprise complexity.',
    icon: Briefcase
  },
  {
    title: 'Technology Companies',
    desc: 'Infrastructure reviews, detection engineering, and DevSecOps-aligned monitoring for software teams.',
    icon: Cpu
  },
  {
    title: 'Financial & Fintech Organizations',
    desc: 'High-signal telemetry, strict access review, and MITRE ATT&CK aligned detection capabilities.',
    icon: Landmark
  },
  {
    title: 'Educational Institutions',
    desc: 'Campus and staff cybersecurity awareness programs, account hygiene, and infrastructure protection.',
    icon: GraduationCap
  },
  {
    title: 'Enterprises in Uzbekistan & Central Asia',
    desc: 'Dedicated consulting, localized understanding, and scalable security architecture support.',
    icon: Building2
  }
];

const WHY_CYVANTA_ITEMS = [
  {
    title: 'Practical Security Solutions',
    description:
      'We focus on security controls that work in real operational environments—prioritizing foundational hygiene, visibility, and high-impact defenses over shelfware.'
  },
  {
    title: 'Clear and Understandable Reporting',
    description:
      'Our findings are written for both technical administrators and business leadership, translating complex vulnerabilities into clear, prioritized action items.'
  },
  {
    title: 'Business-Focused Recommendations',
    description:
      'Every security recommendation accounts for your operational reality, budget constraints, and internal team capacity so improvements are sustainable.'
  },
  {
    title: 'Scalable Security Approach',
    description:
      'Whether starting with a foundational assessment or building out structured detection engineering, our methodology grows alongside your organization.'
  },
  {
    title: 'Focus on the Central Asian Market',
    description:
      'Built specifically for organizations in Uzbekistan and across Central Asia, combining international cybersecurity standards with accessible regional engagement.'
  }
];

// ---------------------------------------------------------------------------
// Session Token Storage Helper (No browser-only authentication or embedded hashes)
// ---------------------------------------------------------------------------

function safeLoadSessionToken(key: string): string | null {
  try {
    return sessionStorage.getItem(key) || localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSaveSessionToken(key: string, val: string | null): void {
  try {
    if (val) {
      sessionStorage.setItem(key, val);
      localStorage.setItem(key, val);
    } else {
      sessionStorage.removeItem(key);
      localStorage.removeItem(key);
    }
  } catch {
    // Ignore storage access errors
  }
}

function CyvantaLogo({ className = 'w-8 h-8' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="cyvantaShieldGrad" x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="55%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#1D4ED8" />
        </linearGradient>
      </defs>
      <path
        d="M20 3.5L6.5 9.2V19.4C6.5 28.1 12.25 35.85 20 38.5C27.75 35.85 33.5 28.1 33.5 19.4V9.2L20 3.5Z"
        stroke="url(#cyvantaShieldGrad)"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        fill="rgba(15, 23, 42, 0.75)"
      />
      <path
        d="M12.5 22.5L26.5 11.5"
        stroke="#38BDF8"
        strokeWidth="2.6"
        strokeLinecap="round"
      />
      <path
        d="M14.5 14.5V18.5M20 23.5H27.5C26.5 28.2 23.6 31.8 20 33.4C16.8 31.9 14.3 28.9 13.2 25"
        stroke="url(#cyvantaShieldGrad)"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="20" cy="23.5" r="2.2" fill="#38BDF8" />
    </svg>
  );
}

// ---------------------------------------------------------------------------
// Main Application Component
// ---------------------------------------------------------------------------

export default function App() {
  // Primary View Switcher: 'website' (All Corporate Sections) | 'soc' (Protected Real-Time SOC Dashboard) | 'admin' (Protected Admin Portal)
  const [activePortalView, setActivePortalView] = useState<'website' | 'soc' | 'admin'>('website');

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeConsoleTab, setActiveConsoleTab] = useState<'telemetry' | 'posture' | 'mitre'>('telemetry');
  const [selectedService, setSelectedService] = useState<ServiceItem | null>(null);
  const [activeApproachIdx, setActiveApproachIdx] = useState<number>(0);
  const [techCategory, setTechCategory] = useState<string>('All');

  // Functional Contact Form State
  const [formData, setFormData] = useState({
    fullName: '',
    companyName: '',
    businessEmail: '',
    serviceOfInterest: 'Security Assessment',
    message: ''
  });
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [formStatus, setFormStatus] = useState<'idle' | 'submitting' | 'confirmed' | 'error'>('idle');
  const [formApiError, setFormApiError] = useState<string>('');
  const [confirmedInquiry, setConfirmedInquiry] = useState<{
    inquiry_id: string;
    full_name: string;
    company_name: string;
    business_email: string;
    service_of_interest: string;
    status: string;
    created_at: string;
    message: string;
    stored_in_database: boolean;
    email_sent: boolean;
    email_status: string;
    email_detail: string;
  } | null>(null);

  // Protected Admin & SOC Authentication State (Strictly Backend JWT — No Browser-Only Fallback)
  const [adminToken, setAdminToken] = useState<string | null>(() =>
    safeLoadSessionToken('cyvanta_admin_jwt')
  );
  const [loginUsername, setLoginUsername] = useState<string>('');
  const [loginPassword, setLoginPassword] = useState<string>('');
  const [showLoginPassword, setShowLoginPassword] = useState<boolean>(false);
  const [loginError, setLoginError] = useState<string>('');
  const [loginLoading, setLoginLoading] = useState<boolean>(false);

  // Real-Time SOC Dashboard State (Requires Admin/Analyst Authentication)
  const [socData, setSocData] = useState<SOCDashboardResponse | null>(null);
  const [socError, setSocError] = useState<string>('');
  const [socSeverityFilter, setSocSeverityFilter] = useState<string>('ALL');
  const [socSearchQuery, setSocSearchQuery] = useState<string>('');
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState<boolean>(true);
  const [, setLastRefreshedAt] = useState<string>('');
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [lastWsEvent, setLastWsEvent] = useState<string>('Awaiting Auth');
  const wsRef = useRef<WebSocket | null>(null);

  // Protected Admin Portal Data State
  const [adminOverview, setAdminOverview] = useState<AdminOverviewResponse | null>(null);
  const [adminInquiries, setAdminInquiries] = useState<ContactInquiryRecord[]>([]);
  const [adminPortalError, setAdminPortalError] = useState<string>('');
  const [adminInquiryFilter, setAdminInquiryFilter] = useState<string>('ALL');
  const [wazuhTestLoading, setWazuhTestLoading] = useState<boolean>(false);
  const [wazuhTestMessage, setWazuhTestMessage] = useState<string>('');

  // Set SEO Page Title
  useEffect(() => {
    document.title = 'CYVANTA SECURITY | Securing Your Digital Future — Central Asia';
  }, []);

  // Fetch Protected SOC Dashboard Data from FastAPI Backend (/api/v1/monitoring/dashboard)
  const fetchSOCDashboard = useCallback(async () => {
    if (!adminToken) {
      setSocData(null);
      return;
    }

    const apiBase =
      typeof window !== 'undefined' && (window as unknown as { CYVANTA_API_BASE?: string }).CYVANTA_API_BASE
        ? (window as unknown as { CYVANTA_API_BASE?: string }).CYVANTA_API_BASE!
        : '';

    try {
      const params = new URLSearchParams({
        severity: socSeverityFilter,
        search: socSearchQuery
      });
      const resp = await fetch(`${apiBase}/api/v1/monitoring/dashboard?${params.toString()}`, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${adminToken}`
        }
      });

      if (resp.status === 401 || resp.status === 403) {
        setAdminToken(null);
        safeSaveSessionToken('cyvanta_admin_jwt', null);
        setSocData(null);
        setSocError('Session expired or unauthorized. Please sign in with your administrator or analyst account.');
        return;
      }

      if (!resp.ok) {
        setSocError(`Backend returned HTTP ${resp.status} when loading SOC monitoring data.`);
        return;
      }

      const data = (await resp.json()) as SOCDashboardResponse;
      setSocData(data);
      setSocError('');
    } catch {
      setSocError(
        'Connection error: Unable to reach the FastAPI monitoring backend (/api/v1/monitoring/dashboard). Verify that the backend container/service is running.'
      );
    }
  }, [adminToken, socSeverityFilter, socSearchQuery]);

  // Fetch Protected Admin Overview & Inquiries when authenticated
  const fetchAdminPortalData = useCallback(async () => {
    if (!adminToken) return;
    try {
      const [ovResp, inqResp] = await Promise.all([
        fetch('/api/v1/admin/overview', {
          headers: { Authorization: `Bearer ${adminToken}`, Accept: 'application/json' }
        }),
        fetch(`/api/v1/admin/inquiries?status_filter=${encodeURIComponent(adminInquiryFilter)}`, {
          headers: { Authorization: `Bearer ${adminToken}`, Accept: 'application/json' }
        })
      ]);

      if (ovResp.status === 401 || ovResp.status === 403) {
        setAdminToken(null);
        safeSaveSessionToken('cyvanta_admin_jwt', null);
        setAdminOverview(null);
        setLoginError('Your session has expired. Please sign in again.');
        return;
      }

      if (ovResp.ok && inqResp.ok) {
        const ovData = (await ovResp.json()) as AdminOverviewResponse;
        const inqData = await inqResp.json();
        setAdminOverview(ovData);
        setAdminInquiries(inqData.inquiries || []);
        setAdminPortalError('');
        return;
      }

      setAdminPortalError(`Backend error (HTTP ${ovResp.status}) while loading administrator overview.`);
    } catch {
      setAdminPortalError(
        'Connection error: Unable to reach the FastAPI backend (/api/v1/admin/overview). Verify the backend and PostgreSQL database are running.'
      );
    }
  }, [adminToken, adminInquiryFilter]);

  useEffect(() => {
    if (activePortalView === 'soc' && adminToken) {
      fetchSOCDashboard();
      setLastRefreshedAt(new Date().toISOString().slice(11, 19) + ' UTC');
    }
  }, [activePortalView, adminToken, fetchSOCDashboard]);

  useEffect(() => {
    if (activePortalView === 'admin' && adminToken) {
      fetchAdminPortalData();
    }
  }, [activePortalView, adminToken, fetchAdminPortalData]);

  // Automatic Live Monitoring Refresh Interval (only when authenticated)
  useEffect(() => {
    if (!autoRefreshEnabled || !adminToken) return;
    if (activePortalView !== 'soc' && activePortalView !== 'admin') return;
    const timer = setInterval(() => {
      if (activePortalView === 'soc') {
        fetchSOCDashboard();
        setLastRefreshedAt(new Date().toISOString().slice(11, 19) + ' UTC');
      } else if (activePortalView === 'admin') {
        fetchAdminPortalData();
      }
    }, 8000);
    return () => clearInterval(timer);
  }, [autoRefreshEnabled, adminToken, activePortalView, fetchSOCDashboard, fetchAdminPortalData]);

  // Connect Authenticated WebSocket for Live SOC Dashboard Updates (/ws/soc?token=...)
  useEffect(() => {
    if (activePortalView !== 'soc' || !adminToken) {
      setWsConnected(false);
      return;
    }
    let ws: WebSocket | null = null;
    try {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const host = window.location.host || 'localhost:8000';
      ws = new WebSocket(`${proto}//${host}/ws/soc?token=${encodeURIComponent(adminToken)}`);
      wsRef.current = ws;

      ws.onopen = () => {
        setWsConnected(true);
        setLastWsEvent('Authenticated WS /ws/soc');
      };
      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          setLastWsEvent(`${parsed.event || 'UPDATE'} @ ${new Date().toLocaleTimeString()}`);
          fetchSOCDashboard();
        } catch {
          // ignore malformed frame
        }
      };
      ws.onerror = () => {
        setWsConnected(false);
      };
      ws.onclose = () => {
        setWsConnected(false);
      };
    } catch {
      setWsConnected(false);
    }

    return () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    };
  }, [activePortalView, adminToken, fetchSOCDashboard]);

  // Apple-style scroll reveal. Sections fade/ease up as a whole, and every
  // claymorphism card inside them enters on its own: rising, un-blurring and
  // scaling up with a small stagger between neighbours, instead of the whole
  // block popping in at once.
  useEffect(() => {
    if (activePortalView !== 'website' && activePortalView !== 'admin' && activePortalView !== 'soc') return;
    let sectionObserver: IntersectionObserver | null = null;
    let cardObserver: IntersectionObserver | null = null;
    const timers: number[] = [];

    const timer = window.setTimeout(() => {
      sectionObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add('is-visible');
              sectionObserver?.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.08, rootMargin: '0px 0px -8% 0px' }
      );
      document.querySelectorAll('.reveal-on-scroll').forEach((n) => sectionObserver?.observe(n));

      cardObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            const el = entry.target as HTMLElement;
            const siblings = el.parentElement
              ? Array.from(el.parentElement.children).filter((s) => s.classList.contains('clay-card'))
              : [el];
            const delay = (Math.max(0, siblings.indexOf(el)) % 4) * 110;
            el.style.transitionDelay = `${delay}ms`;
            el.classList.add('is-in');
            timers.push(window.setTimeout(() => { el.style.transitionDelay = ''; }, delay + 1200));
            cardObserver?.unobserve(el);
          });
        },
        { threshold: 0.12, rootMargin: '0px 0px -6% 0px' }
      );
      document.querySelectorAll<HTMLElement>('main .clay-card').forEach((el) => {
        if (el.classList.contains('is-in')) return;
        el.classList.add('card-enter');
        cardObserver?.observe(el);
      });
    }, 60);

    return () => {
      clearTimeout(timer);
      timers.forEach((t) => clearTimeout(t));
      sectionObserver?.disconnect();
      cardObserver?.disconnect();
    };
  }, [activePortalView, adminToken]);

  // Smooth Scroll Helper
  const scrollToSection = (sectionId: string) => {
    setMobileMenuOpen(false);
    if (activePortalView !== 'website') {
      setActivePortalView('website');
      setTimeout(() => {
        const el = document.getElementById(sectionId);
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 80);
      return;
    }
    const el = document.getElementById(sectionId);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  // Liquid-glass hover tracking: positions the CSS radial highlight at the
  // cursor for any element carrying the `.liquid-glass` class.
  const handleLiquidGlassMove = (e: React.MouseEvent<HTMLElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * 100;
    const y = ((e.clientY - rect.top) / rect.height) * 100;
    e.currentTarget.style.setProperty('--mx', `${x}%`);
    e.currentTarget.style.setProperty('--my', `${y}%`);
  };

  // Global liquid-glass tracking: any element with `.liquid-glass` anywhere in
  // the app (including inside SOCPlatformView) gets its highlight positioned
  // at the cursor, without each button needing its own onMouseMove.
  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const target = e.target instanceof Element ? e.target.closest<HTMLElement>('.liquid-glass') : null;
      if (!target) return;
      const rect = target.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      target.style.setProperty('--mx', `${((e.clientX - rect.left) / rect.width) * 100}%`);
      target.style.setProperty('--my', `${((e.clientY - rect.top) / rect.height) * 100}%`);
    };
    document.addEventListener('pointermove', onMove, { passive: true });
    return () => document.removeEventListener('pointermove', onMove);
  }, []);

  // Pre-select service in contact form and scroll
  const handleSelectServiceForInquiry = (serviceTitle: string) => {
    setSelectedService(null);
    setFormData((prev) => ({ ...prev, serviceOfInterest: serviceTitle }));
    setFormStatus('idle');
    setFormApiError('');
    scrollToSection('contact');
  };

  // Contact Form Validation
  const validateForm = () => {
    const errors: Record<string, string> = {};
    if (!formData.fullName.trim() || formData.fullName.trim().length < 2) {
      errors.fullName = 'Please enter your full name (at least 2 characters).';
    }
    if (!formData.companyName.trim() || formData.companyName.trim().length < 2) {
      errors.companyName = 'Please enter your organization or company name.';
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!formData.businessEmail.trim() || !emailRegex.test(formData.businessEmail.trim())) {
      errors.businessEmail = 'Please enter a valid business email address.';
    }
    if (!formData.serviceOfInterest) {
      errors.serviceOfInterest = 'Please select a service of interest.';
    }
    if (!formData.message.trim() || formData.message.trim().length < 15) {
      errors.message = 'Please provide a brief description of your security needs (at least 15 characters).';
    }
    setFormErrors(errors);
    return Object.keys(errors).length === 0;
  };

  // Functional Contact Form Submission Handler (Strictly Uses FastAPI Backend & PostgreSQL)
  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormApiError('');
    if (!validateForm()) return;

    setFormStatus('submitting');
    const requestPayload = {
      full_name: formData.fullName.trim(),
      company_name: formData.companyName.trim(),
      business_email: formData.businessEmail.trim().toLowerCase(),
      service_of_interest: formData.serviceOfInterest,
      message: formData.message.trim()
    };

    try {
      const resp = await fetch('/api/v1/inquiries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(requestPayload)
      });

      if (resp.status === 429) {
        const errBody = await resp.json().catch(() => ({}));
        setFormApiError(
          errBody.detail || 'Rate limit exceeded. Please wait before submitting another inquiry.'
        );
        setFormStatus('error');
        return;
      }

      if (resp.status === 422 || resp.status === 400) {
        const errBody = await resp.json().catch(() => ({}));
        setFormApiError(
          typeof errBody.detail === 'string'
            ? errBody.detail
            : 'Backend validation failed. Please check your input fields.'
        );
        setFormStatus('error');
        return;
      }

      if (!resp.ok) {
        setFormApiError(`Server error (HTTP ${resp.status}): Could not store inquiry in database.`);
        setFormStatus('error');
        return;
      }

      const result = await resp.json();
      if (result && result.confirmed && result.inquiry_id) {
        const emailNotif = result.email_notification || {};
        setConfirmedInquiry({
          inquiry_id: result.inquiry_id,
          full_name: result.inquiry.full_name,
          company_name: result.inquiry.company_name,
          business_email: result.inquiry.business_email,
          service_of_interest: result.inquiry.service_of_interest,
          status: result.inquiry.status,
          created_at: result.created_at,
          message: result.message,
          stored_in_database: Boolean(result.stored_in_database ?? true),
          email_sent: Boolean(result.email_sent ?? emailNotif.sent ?? false),
          email_status: String(result.email_status || emailNotif.status || 'NOT_CONFIGURED'),
          email_detail: String(
            emailNotif.detail ||
              'Email notification was not sent because no email provider is configured.'
          )
        });
        setFormStatus('confirmed');
        return;
      }

      setFormApiError('Unexpected response from backend API.');
      setFormStatus('error');
    } catch {
      setFormApiError(
        'Connection error: Unable to reach the CYVANTA FastAPI backend (/api/v1/inquiries). Please verify that the backend service and PostgreSQL database are running.'
      );
      setFormStatus('error');
    }
  };

  const handleResetForm = () => {
    setFormData({
      fullName: '',
      companyName: '',
      businessEmail: '',
      serviceOfInterest: 'Security Assessment',
      message: ''
    });
    setFormErrors({});
    setFormApiError('');
    setConfirmedInquiry(null);
    setFormStatus('idle');
  };

  // Admin Login Handler — Strictly Authenticates via FastAPI Backend (/api/v1/auth/login)
  const handleAdminLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError('');
    if (!loginUsername.trim() || !loginPassword) {
      setLoginError('Please enter both administrator username and password.');
      return;
    }

    setLoginLoading(true);
    try {
      const resp = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          username: loginUsername.trim(),
          password: loginPassword
        })
      });

      if (resp.ok) {
        const data = await resp.json();
        if (data && data.access_token) {
          setAdminToken(data.access_token);
          safeSaveSessionToken('cyvanta_admin_jwt', data.access_token);
          setLoginPassword('');
          setLoginError('');
          setLoginLoading(false);
          return;
        }
      }

      if (resp.status === 401 || resp.status === 403 || resp.status === 429 || resp.status === 422) {
        const err = await resp.json().catch(() => ({}));
        setLoginError(
          typeof err.detail === 'string'
            ? err.detail
            : 'Invalid administrator username or password.'
        );
        setLoginLoading(false);
        return;
      }

      setLoginError(
        `Backend authentication service returned HTTP ${resp.status}. Please check backend logs and PostgreSQL connectivity.`
      );
    } catch {
      setLoginError(
        'Connection error: Unable to reach the CYVANTA FastAPI authentication backend (/api/v1/auth/login). Ensure the FastAPI backend and PostgreSQL database are running.'
      );
    }
    setLoginLoading(false);
  };

  const handleAdminLogout = () => {
    setAdminToken(null);
    setAdminOverview(null);
    setSocData(null);
    safeSaveSessionToken('cyvanta_admin_jwt', null);
  };

  const handleUpdateInquiryStatus = async (
    inquiryId: string,
    newStatus: 'NEW' | 'IN_REVIEW' | 'RESOLVED' | 'ARCHIVED'
  ) => {
    if (!adminToken) return;
    try {
      const resp = await fetch(`/api/v1/admin/inquiries/${encodeURIComponent(inquiryId)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (resp.ok) {
        fetchAdminPortalData();
        return;
      }
      setAdminPortalError(`Failed to update inquiry ${inquiryId} (HTTP ${resp.status}).`);
    } catch {
      setAdminPortalError('Connection error: Unable to reach backend to update inquiry status.');
    }
  };

  const handleTriggerWazuhConnectionTest = async () => {
    if (!adminToken) return;
    setWazuhTestLoading(true);
    setWazuhTestMessage('');
    try {
      const resp = await fetch('/api/v1/admin/wazuh/test', {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}`, Accept: 'application/json' }
      });
      if (resp.ok) {
        const res = await resp.json();
        setWazuhTestMessage(`[${res.status}] ${res.message}`);
        setWazuhTestLoading(false);
        fetchAdminPortalData();
        return;
      }
      setWazuhTestMessage(`[ERROR] Backend returned HTTP ${resp.status} during Wazuh connection test.`);
    } catch {
      setWazuhTestMessage(
        '[CONNECTION_ERROR] Unable to reach the FastAPI backend (/api/v1/admin/wazuh/test).'
      );
    }
    setWazuhTestLoading(false);
  };

  const filteredTech =
    techCategory === 'All'
      ? TECH_STACK
      : TECH_STACK.filter((item) => item.category === techCategory);

  return (
    <div className="min-h-screen bg-[#040814] text-slate-100 font-sans selection:bg-sky-500/30 selection:text-sky-200 overflow-x-hidden">
      {/* Subtle Enterprise Grid & Ambient Top Glow */}
      <div
        className="fixed inset-0 pointer-events-none z-0 opacity-25"
        style={{
          backgroundImage:
            'radial-gradient(circle at 50% 0%, rgba(37, 99, 235, 0.18), transparent 55%), linear-gradient(to right, rgba(30, 41, 59, 0.35) 1px, transparent 1px), linear-gradient(to bottom, rgba(30, 41, 59, 0.35) 1px, transparent 1px)',
          backgroundSize: '100% 100%, 48px 48px, 48px 48px'
        }}
      />

      {/* Flowing blue/indigo/violet light ribbons that react to scrolling */}
      {activePortalView === 'website' && <AuroraBackdrop />}

      {/* Scroll-driven particle object that morphs shield -> globe -> radar -> lock -> AI chip -> verified shield */}
      {activePortalView === 'website' && <CyberMorph />}

      {/* Admin portal: violet-led ribbons + a rotating 'secured vault' dial behind the sign-in card */}
      {activePortalView === 'admin' && <AuroraBackdrop variant="admin" />}
      {activePortalView === 'admin' && <VaultRings mode={adminToken ? 'dashboard' : 'login'} />}
      {/* Blue-to-violet digital rain on the signed-in dashboard; intensifies while scrolling */}
      {activePortalView === 'admin' && !!adminToken && <MatrixRain />}

      {/* SOC monitor: cyan-led telemetry ribbons + the same scroll-reactive digital rain */}
      {activePortalView === 'soc' && <AuroraBackdrop variant="soc" />}
      {activePortalView === 'soc' && <MatrixRain />}

      {/* ================================================================= */}
      {/* NAVIGATION HEADER                                                 */}
      {/* ================================================================= */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#040814]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-20 flex items-center justify-between">
          {/* Brand Logo */}
          <button
            type="button"
            onClick={() => scrollToSection('home')}
            className="liquid-glass flex items-center gap-3 text-left group focus:outline-none"
          >
            <CyvantaLogo className="w-9 h-9 transition-transform duration-300 group-hover:scale-105" />
            <div>
              <span className="block text-base sm:text-lg font-bold tracking-wider text-white">
                CYVANTA <span className="text-sky-400 font-semibold">SECURITY</span>
              </span>
              <span className="block text-[10px] font-mono uppercase tracking-widest text-slate-400">
                Securing Your Digital Future
              </span>
            </div>
          </button>

          {/* Desktop Navigation */}
          <nav aria-label="Main Navigation" className="hidden xl:flex items-center gap-1">
            {[
              { label: 'About', id: 'about' },
              { label: 'Services', id: 'services' },
              { label: 'Our Approach', id: 'approach' },
              { label: 'Technology', id: 'technology' },
              { label: 'Why Cyvanta', id: 'why-cyvanta' },
              { label: 'Contact', id: 'contact' }
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => scrollToSection(item.id)}
                onMouseMove={handleLiquidGlassMove}
                className={`liquid-glass px-3 py-2 text-sm font-medium rounded-lg border border-transparent transition-colors ${
                  activePortalView === 'website'
                    ? 'text-slate-300 hover:text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Full-Stack Portal Switchers & Primary CTA */}
          <div className="hidden md:flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setActivePortalView('soc')}
              onMouseMove={handleLiquidGlassMove}
              className={`liquid-glass inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-mono uppercase tracking-wider border transition-all ${
                activePortalView === 'soc'
                  ? 'bg-sky-500/20 text-sky-300 border-sky-400/60 shadow-sm'
                  : 'bg-slate-900/90 text-slate-300 border-slate-700/80 hover:border-sky-500/50 hover:text-white'
              }`}
            >
              <Activity className="w-3.5 h-3.5 text-sky-400" />
              <span>SOC Monitor</span>
            </button>

            <button
              type="button"
              onClick={() => setActivePortalView('admin')}
              onMouseMove={handleLiquidGlassMove}
              className={`liquid-glass inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-mono uppercase tracking-wider border transition-all ${
                activePortalView === 'admin'
                  ? 'bg-blue-600/30 text-sky-200 border-blue-400/60 shadow-sm'
                  : 'bg-slate-900/90 text-slate-300 border-slate-700/80 hover:border-blue-500/50 hover:text-white'
              }`}
            >
              <Lock className="w-3.5 h-3.5 text-sky-400" />
              <span>Admin Portal</span>
            </button>

            <button
              type="button"
              onClick={() => scrollToSection('contact')}
              onMouseMove={handleLiquidGlassMove}
              className="liquid-glass inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-gradient-to-br from-blue-600 to-violet-600 hover:from-blue-500 hover:to-violet-500 border border-blue-500/50 shadow-sm shadow-blue-950/50 transition-all"
            >
              <span>Contact Our Team</span>
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>

          {/* Mobile Menu Toggle */}
          <button
            type="button"
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            aria-expanded={mobileMenuOpen}
            aria-label="Toggle navigation menu"
            className="liquid-glass md:hidden p-2.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800/60 border border-slate-800"
          >
            {mobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
          </button>
        </div>

        {/* Mobile Navigation Drawer */}
        {mobileMenuOpen && (
          <div className="md:hidden border-b border-slate-800 bg-[#070D1F] px-4 pt-3 pb-6 space-y-2">
            {[
              { label: 'Home', id: 'home' },
              { label: 'About Us', id: 'about' },
              { label: 'Our Services', id: 'services' },
              { label: 'Our Approach', id: 'approach' },
              { label: 'Technology & Expertise', id: 'technology' },
              { label: 'Why CYVANTA?', id: 'why-cyvanta' },
              { label: 'Contact', id: 'contact' }
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => scrollToSection(item.id)}
                className="liquid-glass w-full text-left px-3 py-2.5 rounded-lg text-sm font-medium text-slate-200 hover:bg-slate-800/70 hover:text-sky-400 transition-colors flex items-center justify-between"
              >
                <span>{item.label}</span>
                <ChevronRight className="w-4 h-4 text-slate-500" />
              </button>
            ))}
            <div className="pt-3 border-t border-slate-800/80 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setActivePortalView('soc');
                }}
                className="liquid-glass py-2.5 px-3 rounded-lg text-xs font-mono uppercase text-center bg-slate-900 border border-slate-700 text-sky-300"
              >
                SOC Monitor
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setActivePortalView('admin');
                }}
                className="liquid-glass py-2.5 px-3 rounded-lg text-xs font-mono uppercase text-center bg-slate-900 border border-slate-700 text-slate-200"
              >
                Admin Portal
              </button>
            </div>
            <div className="pt-2 flex flex-col gap-2">
              <button
                type="button"
                onClick={() => scrollToSection('contact')}
                className="liquid-glass w-full py-2.5 px-4 rounded-lg text-sm font-semibold text-center bg-blue-600 text-white hover:bg-blue-500"
              >
                Contact Our Team
              </button>
            </div>
          </div>
        )}
      </header>

      {/* ================================================================= */}
      {/* VIEW 1: PROTECTED REAL-TIME SECURITY DASHBOARD (SOC MONITOR)      */}
      {/* ================================================================= */}
      {activePortalView === 'soc' && (
        !adminToken ? (
          <main className="relative z-10 py-10 lg:py-14 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-8">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
              <div>
                <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                  <Radio className="w-3.5 h-3.5" />
                  <span>CYVANTA // PROTECTED AI ASSESSMENT &amp; SOC PLATFORM</span>
                </div>
                <h1 className="text-2xl sm:text-3xl font-bold text-white mt-1">
                  AI-Powered Cybersecurity Assessment &amp; Monitoring Platform
                </h1>
              </div>
              <button
                type="button"
                onClick={() => setActivePortalView('website')}
                className="liquid-glass inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white"
              >
                <span>Back to Main Website</span>
              </button>
            </div>

            <div className="clay-card max-w-md mx-auto p-6 sm:p-8 rounded-2xl bg-[#080F23] border border-slate-800 shadow-2xl space-y-6">
              <div className="flex items-center gap-3">
                <div className="clay-card p-3 rounded-xl bg-blue-600/10 border border-blue-500/30 text-sky-400">
                  <Lock className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">SOC Platform Requires Authentication</h2>
                  <p className="text-xs text-slate-400">
                    Nmap assessments, TShark telemetry, Wazuh alerts, Gemini AI analysis, and PDF reports are protected by RBAC.
                  </p>
                </div>
              </div>

              {loginError && (
                <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300">
                  {loginError}
                </div>
              )}

              <form onSubmit={handleAdminLogin} className="space-y-4">
                <div>
                  <label
                    htmlFor="socLoginUsername"
                    className="block text-xs font-mono uppercase text-slate-300 mb-1.5"
                  >
                    Administrator / Analyst Username
                  </label>
                  <input
                    id="socLoginUsername"
                    type="text"
                    value={loginUsername}
                    onChange={(e) => setLoginUsername(e.target.value)}
                    placeholder="Enter username"
                    className="w-full px-4 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-400"
                  />
                </div>
                <div>
                  <label
                    htmlFor="socLoginPassword"
                    className="block text-xs font-mono uppercase text-slate-300 mb-1.5"
                  >
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="socLoginPassword"
                      type={showLoginPassword ? 'text' : 'password'}
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="••••••••••••••••"
                      autoComplete="current-password"
                      className="w-full pl-4 pr-12 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-400"
                    />
                    <button
                      type="button"
                      onClick={() => setShowLoginPassword((v) => !v)}
                      aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                      aria-pressed={showLoginPassword}
                      title={showLoginPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-sky-300 hover:bg-slate-800/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/60 transition-colors"
                    >
                      {showLoginPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={loginLoading}
                  className="liquid-glass w-full py-3 rounded-lg text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors"
                >
                  {loginLoading ? 'Authenticating with FastAPI Backend...' : 'Sign In to SOC Platform'}
                </button>
              </form>
            </div>
          </main>
        ) : (
          <SOCPlatformView
            adminToken={adminToken}
            wsConnected={wsConnected}
            lastWsEvent={lastWsEvent}
            autoRefreshEnabled={autoRefreshEnabled}
            setAutoRefreshEnabled={setAutoRefreshEnabled}
            onLogout={handleAdminLogout}
            onBackToWebsite={() => setActivePortalView('website')}
          />
        )
      )}

      {/* ================================================================= */}
      {/* VIEW 2: PROTECTED ADMIN DASHBOARD                                 */}
      {/* ================================================================= */}
      {activePortalView === 'admin' && (
        <main className="relative z-10 py-10 lg:py-14 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-8">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
            <div>
              <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                <Lock className="w-3.5 h-3.5" />
                <span>CYVANTA // PROTECTED ADMINISTRATOR PORTAL (RBAC)</span>
              </div>
              <h1 className="text-2xl sm:text-3xl font-bold text-white mt-1">
                Executive Operations &amp; Inquiry Management
              </h1>
            </div>
            <div className="flex items-center gap-3">
              {adminToken && (
                <button
                  type="button"
                  onClick={handleAdminLogout}
                  className="liquid-glass inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-mono bg-rose-950/60 hover:bg-rose-900/60 text-rose-200 border border-rose-500/40"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign Out</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setActivePortalView('website')}
                className="liquid-glass inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white"
              >
                <span>Back to Main Website</span>
              </button>
            </div>
          </div>

          {!adminToken ? (
            <div className="max-w-md mx-auto p-6 sm:p-8 rounded-2xl clay-card bg-[#080F23] border border-slate-800 shadow-2xl space-y-6">
              <div className="flex items-center gap-3">
                <div className="clay-card p-3 rounded-xl bg-blue-600/10 border border-blue-500/30 text-sky-400">
                  <KeyRound className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Administrator Sign In</h2>
                  <p className="text-xs text-slate-400">
                    Authenticated strictly via FastAPI Backend (/api/v1/auth/login) &amp; PostgreSQL
                  </p>
                </div>
              </div>

              {loginError && (
                <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300">
                  {loginError}
                </div>
              )}

              <form onSubmit={handleAdminLogin} className="space-y-4">
                <div>
                  <label
                    htmlFor="adminUsername"
                    className="block text-xs font-mono uppercase text-slate-300 mb-1.5"
                  >
                    Username
                  </label>
                  <input
                    id="adminUsername"
                    type="text"
                    value={loginUsername}
                    onChange={(e) => setLoginUsername(e.target.value)}
                    placeholder="Enter administrator username"
                    className="w-full px-4 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-400"
                  />
                </div>
                <div>
                  <label
                    htmlFor="adminPassword"
                    className="block text-xs font-mono uppercase text-slate-300 mb-1.5"
                  >
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="adminPassword"
                      type={showLoginPassword ? 'text' : 'password'}
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="••••••••••••••••"
                      autoComplete="current-password"
                      className="w-full pl-4 pr-12 py-2.5 rounded-lg bg-[#050A18] border border-slate-700 text-sm text-white focus:outline-none focus:border-sky-400"
                    />
                    <button
                      type="button"
                      onClick={() => setShowLoginPassword((v) => !v)}
                      aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                      aria-pressed={showLoginPassword}
                      title={showLoginPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-sky-300 hover:bg-slate-800/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/60 transition-colors"
                    >
                      {showLoginPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={loginLoading}
                  onMouseMove={handleLiquidGlassMove}
                  className="liquid-glass w-full py-3 rounded-xl text-sm font-semibold text-white bg-gradient-to-r from-blue-600 via-indigo-600 to-violet-600 hover:from-blue-500 hover:via-indigo-500 hover:to-violet-500 border border-indigo-400/40 disabled:opacity-50 transition-colors"
                >
                  {loginLoading ? 'Authenticating with FastAPI...' : 'Sign In to Admin Dashboard'}
                </button>
              </form>

            </div>
          ) : (
            <div className="space-y-8">
              {adminPortalError && (
                <div className="clay-card p-4 rounded-xl bg-rose-950/50 border border-rose-500/40 text-xs font-mono text-rose-200">
                  {adminPortalError}
                </div>
              )}

              {/* Top Metrics Row */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800">
                  <div className="text-xs font-mono uppercase text-slate-400">Total Inquiries</div>
                  <div className="text-3xl font-bold text-white font-mono mt-1">
                    {adminOverview?.metrics.total_inquiries ?? 0}
                  </div>
                  <div className="text-xs text-sky-400 mt-1">Persisted in PostgreSQL</div>
                </div>
                <div className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800">
                  <div className="text-xs font-mono uppercase text-slate-400">New Unreviewed</div>
                  <div className="text-3xl font-bold text-amber-400 font-mono mt-1">
                    {adminOverview?.metrics.new_inquiries ?? 0}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">Status: NEW</div>
                </div>
                <div className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800">
                  <div className="text-xs font-mono uppercase text-slate-400">Database Health</div>
                  <div className="text-xl font-bold text-emerald-400 font-mono mt-2">
                    {adminOverview?.system_health.database.status || 'HEALTHY'}
                  </div>
                  <div className="text-xs text-slate-400 mt-1 truncate">
                    {adminOverview?.system_health.database.engine}
                  </div>
                </div>
                <div className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800">
                  <div className="text-xs font-mono uppercase text-slate-400">Authenticated Admin</div>
                  <div className="text-lg font-bold text-white font-mono mt-2">
                    {adminOverview?.admin.username} ({adminOverview?.admin.role})
                  </div>
                  <div className="text-xs text-sky-400 mt-1">{adminOverview?.admin.email}</div>
                </div>
              </div>

              {/* Service Request Breakdown & Security Monitoring Connection Controls */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 p-6 rounded-2xl clay-card bg-[#080F23] border border-slate-800 space-y-4">
                  <h2 className="text-base font-bold text-white">Service Request Statistics</h2>
                  <div className="space-y-2.5">
                    {(adminOverview?.metrics.service_breakdown || []).map((item) => (
                      <div
                        key={item.service}
                        className="clay-card p-3 rounded-xl bg-[#050A18] border border-slate-800 flex items-center justify-between text-xs"
                      >
                        <span className="text-slate-200 font-medium">{item.service}</span>
                        <span className="px-2.5 py-0.5 rounded bg-blue-500/10 text-sky-300 border border-blue-500/30 font-mono">
                          {item.count} inquiry(s)
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="lg:col-span-7 p-6 rounded-2xl clay-card bg-[#080F23] border border-slate-800 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="text-base font-bold text-white">
                        Wazuh Manager / Indexer &amp; TShark Sensor Status
                      </h2>
                      <p className="text-xs text-slate-400">
                        Live diagnostic check for Wazuh Manager API, Wazuh Indexer API, and passive TShark sensor
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={handleTriggerWazuhConnectionTest}
                      disabled={wazuhTestLoading}
                      className="liquid-glass px-3.5 py-2 rounded-lg text-xs font-mono bg-blue-600 hover:bg-blue-500 text-white transition-colors"
                    >
                      {wazuhTestLoading ? 'Testing Wazuh Manager & Indexer...' : 'Test Wazuh Connection'}
                    </button>
                  </div>

                  {wazuhTestMessage && (
                    <div className="clay-card p-3 rounded-xl bg-[#050A18] border border-sky-500/40 text-xs font-mono text-sky-300">
                      {wazuhTestMessage}
                    </div>
                  )}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                    <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1.5">
                      <div className="font-mono text-slate-400">WAZUH MANAGER &amp; INDEXER</div>
                      <div className="font-mono font-bold text-amber-300">
                        {adminOverview?.monitoring_status.wazuh.status || 'NOT_CONFIGURED'}
                      </div>
                      <p className="text-slate-400 leading-relaxed">
                        {adminOverview?.monitoring_status.wazuh.message}
                      </p>
                    </div>
                    <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-1.5">
                      <div className="font-mono text-slate-400">TSHARK PASSIVE SENSOR</div>
                      <div className="font-mono font-bold text-amber-300">
                        {adminOverview?.monitoring_status.sensor.status_label ||
                          'Monitoring sensor not connected.'}
                      </div>
                      <p className="text-slate-400 leading-relaxed">
                        {adminOverview?.monitoring_status.sensor.detail}
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Client Inquiries Management Table */}
              <div className="p-6 rounded-2xl clay-card bg-[#080F23] border border-slate-800 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-lg font-bold text-white">Client Service Inquiries</h2>
                    <p className="text-xs text-slate-400">
                      Review submissions saved in PostgreSQL and update engagement status
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {['ALL', 'NEW', 'IN_REVIEW', 'RESOLVED', 'ARCHIVED'].map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setAdminInquiryFilter(st)}
                        className={`liquid-glass px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors ${
                          adminInquiryFilter === st
                            ? 'bg-blue-600 text-white border-blue-500'
                            : 'bg-[#050A18] text-slate-400 border-slate-800 hover:text-white'
                        }`}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 font-mono uppercase">
                        <th className="py-3 px-3">Inquiry ID</th>
                        <th className="py-3 px-3">Timestamp</th>
                        <th className="py-3 px-3">Client / Organization</th>
                        <th className="py-3 px-3">Service</th>
                        <th className="py-3 px-3">Message</th>
                        <th className="py-3 px-3">Status &amp; Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {adminInquiries.map((inq) => (
                        <tr key={inq.inquiry_id} className="hover:bg-slate-900/50">
                          <td className="py-3.5 px-3 font-mono text-sky-400 whitespace-nowrap">
                            {inq.inquiry_id}
                          </td>
                          <td className="py-3.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                            {inq.created_at.slice(0, 19).replace('T', ' ')}
                          </td>
                          <td className="py-3.5 px-3">
                            <div className="font-semibold text-white">{inq.full_name}</div>
                            <div className="text-slate-400">
                              {inq.company_name} • {inq.business_email}
                            </div>
                          </td>
                          <td className="py-3.5 px-3 text-slate-200 whitespace-nowrap">
                            {inq.service_of_interest}
                          </td>
                          <td className="py-3.5 px-3 text-slate-300 max-w-xs">{inq.message}</td>
                          <td className="py-3.5 px-3 whitespace-nowrap">
                            <select
                              aria-label={`Status for ${inq.inquiry_id}`}
                              value={inq.status}
                              onChange={(e) =>
                                handleUpdateInquiryStatus(
                                  inq.inquiry_id,
                                  e.target.value as 'NEW' | 'IN_REVIEW' | 'RESOLVED' | 'ARCHIVED'
                                )
                              }
                              className="px-2.5 py-1.5 rounded bg-[#050A18] border border-slate-700 text-xs font-mono text-sky-300 focus:outline-none focus:border-sky-400"
                            >
                              <option value="NEW">NEW</option>
                              <option value="IN_REVIEW">IN_REVIEW</option>
                              <option value="RESOLVED">RESOLVED</option>
                              <option value="ARCHIVED">ARCHIVED</option>
                            </select>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* System Audit & Activity Log */}
              <div className="p-6 rounded-2xl clay-card bg-[#080F23] border border-slate-800 space-y-4">
                <h2 className="text-base font-bold text-white">Security &amp; Audit Activity Log (PostgreSQL)</h2>
                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {(adminOverview?.recent_activity || []).map((log) => (
                    <div
                      key={log.id}
                      className="clay-card p-3 rounded-xl bg-[#050A18] border border-slate-800/90 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono"
                    >
                      <div className="space-x-2">
                        <span className="text-sky-400">[{log.category}]</span>
                        <span className="text-white font-semibold">{log.action}</span>
                        <span className="text-slate-400">by {log.actor}</span>
                        <span className="text-slate-300">— {log.details}</span>
                      </div>
                      <span className="text-slate-500 shrink-0">
                        {log.created_at.slice(0, 19).replace('T', ' ')}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>
      )}

      {/* ================================================================= */}
      {/* VIEW 3: EXISTING CORPORATE WEBSITE SECTIONS (PRESERVED + WIRED)  */}
      {/* ================================================================= */}
      {activePortalView === 'website' && (
        <main className="relative z-10">
          {/* 1. HOME PAGE / HERO SECTION */}
          <section id="home" className="relative pt-12 pb-20 lg:pt-20 lg:pb-28 border-b border-slate-800/70">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-10 items-center">
                {/* Left Column: Brand Positioning & Value Proposition */}
                <div className="lg:col-span-6 space-y-6">
                  <div className="inline-flex items-center gap-2.5 px-3.5 py-1.5 rounded-full bg-slate-900/90 border border-slate-700/80 text-xs font-mono text-sky-400">
                    <Shield className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                    <span>ADVANCED CYBERSECURITY. BUILT FOR CENTRAL ASIA.</span>
                  </div>

                  <h1 className="text-3xl sm:text-5xl lg:text-[52px] font-bold tracking-tight text-white leading-[1.12]">
                    Protecting Businesses in an{' '}
                    <span className="text-transparent bg-clip-text bg-gradient-to-r from-sky-400 via-blue-400 to-blue-500">
                      Evolving Digital World.
                    </span>
                  </h1>

                  <p className="text-base sm:text-lg text-slate-300 leading-relaxed max-w-2xl">
                    CYVANTA SECURITY helps organizations across Central Asia identify security weaknesses,
                    strengthen their defenses, and build resilient digital environments.
                  </p>

                  {/* Primary, Secondary & Live SOC Quick Launch CTAs */}
                  <div className="pt-2 flex flex-wrap items-center gap-3.5">
                    <button
                      type="button"
                      onClick={() => scrollToSection('services')}
                      className="liquid-glass inline-flex items-center justify-center gap-2.5 px-6 py-3.5 rounded-lg text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 border border-blue-500 shadow-lg shadow-blue-950/60 transition-all"
                    >
                      <span>Explore Our Services</span>
                      <ArrowRight className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => scrollToSection('contact')}
                      className="liquid-glass inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-lg text-sm font-semibold text-slate-200 bg-slate-900/90 hover:bg-slate-800 border border-slate-700/80 transition-all"
                    >
                      <span>Contact Our Team</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setActivePortalView('soc')}
                      className="liquid-glass inline-flex items-center justify-center gap-2 px-4 py-3.5 rounded-lg text-xs font-mono uppercase tracking-wider text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 transition-all"
                    >
                      <Activity className="w-4 h-4" />
                      <span>Open Live SOC Monitor</span>
                    </button>
                  </div>

                  {/* Operational Focus Pillars */}
                  <div className="pt-6 border-t border-slate-800/80 grid grid-cols-3 gap-4 sm:gap-6">
                    <div>
                      <div className="text-xs font-mono uppercase tracking-wider text-sky-400 font-semibold">
                        Core Focus
                      </div>
                      <div className="mt-1 text-sm font-medium text-slate-200">
                        Assessment, Monitoring &amp; Detection
                      </div>
                    </div>
                    <div>
                      <div className="text-xs font-mono uppercase tracking-wider text-sky-400 font-semibold">
                        Methodology
                      </div>
                      <div className="mt-1 text-sm font-medium text-slate-200">
                        MITRE ATT&amp;CK &amp; Open Standards
                      </div>
                    </div>
                    <div>
                      <div className="text-xs font-mono uppercase tracking-wider text-sky-400 font-semibold">
                        Regional Focus
                      </div>
                      <div className="mt-1 text-sm font-medium text-slate-200">
                        Uzbekistan &amp; Central Asia
                      </div>
                    </div>
                  </div>
                </div>

                {/* Right Column: Interactive SOC & Telemetry Architecture Visual */}
                <div className="lg:col-span-6">
                  <div className="relative rounded-2xl clay-card bg-[#080F23] border border-slate-800 shadow-2xl shadow-black/80 overflow-hidden">
                    <div className="px-4 py-3 bg-[#0B142E] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="w-2.5 h-2.5 rounded-full bg-slate-600" />
                        <span className="w-2.5 h-2.5 rounded-full bg-slate-600" />
                        <span className="w-2.5 h-2.5 rounded-full bg-sky-400" />
                        <span className="ml-2 text-xs font-mono text-slate-300 tracking-wide">
                          CYVANTA // SECURITY ARCHITECTURE VIEW
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setActivePortalView('soc')}
                        className="liquid-glass px-2.5 py-0.5 text-[10px] font-mono uppercase tracking-wider bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-500/30 rounded transition-colors"
                      >
                        Launch Full SOC Dashboard →
                      </button>
                    </div>

                    <div className="px-4 pt-3 bg-[#080F23] border-b border-slate-800/80 flex items-center gap-2 overflow-x-auto">
                      <button
                        type="button"
                        onClick={() => setActiveConsoleTab('telemetry')}
                        className={`liquid-glass px-3 py-2 text-xs font-mono rounded-t-lg border-b-2 transition-colors whitespace-nowrap ${
                          activeConsoleTab === 'telemetry'
                            ? 'border-sky-400 text-sky-300 bg-slate-900/90'
                            : 'border-transparent text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        01. Log &amp; Endpoint Telemetry
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveConsoleTab('posture')}
                        className={`liquid-glass px-3 py-2 text-xs font-mono rounded-t-lg border-b-2 transition-colors whitespace-nowrap ${
                          activeConsoleTab === 'posture'
                            ? 'border-sky-400 text-sky-300 bg-slate-900/90'
                            : 'border-transparent text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        02. Posture Domains
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveConsoleTab('mitre')}
                        className={`liquid-glass px-3 py-2 text-xs font-mono rounded-t-lg border-b-2 transition-colors whitespace-nowrap ${
                          activeConsoleTab === 'mitre'
                            ? 'border-sky-400 text-sky-300 bg-slate-900/90'
                            : 'border-transparent text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        03. Detection Logic (Sigma)
                      </button>
                    </div>

                    <div className="p-5 sm:p-6 space-y-5">
                      {activeConsoleTab === 'telemetry' && (
                        <div className="space-y-4">
                          <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                            <span>DEFENSIVE VISIBILITY PIPELINE</span>
                            <span className="text-sky-400">WAZUH + SYSMON + TSHARK SENSOR</span>
                          </div>

                          <div className="space-y-3">
                            <div className="p-3.5 rounded-xl bg-[#0C1631] border border-slate-800/90 flex items-center justify-between gap-4">
                              <div className="flex items-center gap-3">
                                <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-sky-400">
                                  <Server className="w-4 h-4" />
                                </div>
                                <div>
                                  <div className="text-xs font-semibold text-white">
                                    Endpoint &amp; Passive Sensor Instrumentation
                                  </div>
                                  <div className="text-[11px] text-slate-400">
                                    Wazuh agents, Sysmon telemetry &amp; sanitized lab TShark metadata
                                  </div>
                                </div>
                              </div>
                              <span className="px-2.5 py-1 rounded text-[10px] font-mono bg-slate-900 text-sky-400 border border-slate-700 shrink-0">
                                COLLECTION
                              </span>
                            </div>

                            <div className="p-3.5 rounded-xl bg-[#0C1631] border border-slate-800/90 flex items-center justify-between gap-4">
                              <div className="flex items-center gap-3">
                                <div className="p-2 rounded-lg bg-sky-500/10 border border-sky-500/30 text-sky-400">
                                  <Code2 className="w-4 h-4" />
                                </div>
                                <div>
                                  <div className="text-xs font-semibold text-white">
                                    Sigma Rule &amp; MITRE ATT&amp;CK Correlation
                                  </div>
                                  <div className="text-[11px] text-slate-400">
                                    Suspicious process execution, lateral movement &amp; auth anomalies
                                  </div>
                                </div>
                              </div>
                              <span className="px-2.5 py-1 rounded text-[10px] font-mono bg-slate-900 text-sky-400 border border-slate-700 shrink-0">
                                DETECTION
                              </span>
                            </div>

                            <div className="p-3.5 rounded-xl bg-[#0C1631] border border-slate-800/90 flex items-center justify-between gap-4">
                              <div className="flex items-center gap-3">
                                <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                                  <ShieldCheck className="w-4 h-4" />
                                </div>
                                <div>
                                  <div className="text-xs font-semibold text-white">
                                    Alert Prioritization &amp; Live SOC Stream
                                  </div>
                                  <div className="text-[11px] text-slate-400">
                                    FastAPI + PostgreSQL + WebSocket real-time alert triage
                                  </div>
                                </div>
                              </div>
                              <span className="px-2.5 py-1 rounded text-[10px] font-mono bg-emerald-950/60 text-emerald-300 border border-emerald-700/50 shrink-0">
                                RESPONSE
                              </span>
                            </div>
                          </div>

                          <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800 flex items-center justify-between text-xs text-slate-400">
                            <span>
                              Architecture: Protected SOC Stream (Requires Analyst/Admin Auth)
                            </span>
                            <button
                              type="button"
                              onClick={() => setActivePortalView('soc')}
                              className="liquid-glass text-sky-400 hover:text-sky-300 font-medium inline-flex items-center gap-1"
                            >
                              <span>Open SOC Dashboard</span>
                              <ArrowRight className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      )}

                      {activeConsoleTab === 'posture' && (
                        <div className="space-y-4">
                          <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                            <span>SECURITY ASSESSMENT REVIEW DOMAINS</span>
                            <span className="text-sky-400">BASELINE CHECKLIST</span>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            {[
                              {
                                domain: 'Access Control Review',
                                focus: 'Privilege separation, MFA enforcement, dormant account audit',
                                tag: 'Identity'
                              },
                              {
                                domain: 'Infrastructure Review',
                                focus: 'Exposed services, network segmentation, firewall rule hygiene',
                                tag: 'Network & Host'
                              },
                              {
                                domain: 'Backup & Update Practices',
                                focus: 'Offline backup verification, patch cycles, recovery readiness',
                                tag: 'Resilience'
                              },
                              {
                                domain: 'Employee Awareness',
                                focus: 'Phishing resistance, password hygiene, reporting workflows',
                                tag: 'Human Layer'
                              }
                            ].map((item) => (
                              <div
                                key={item.domain}
                                className="p-3.5 rounded-xl bg-[#0C1631] border border-slate-800 space-y-1.5"
                              >
                                <div className="flex items-center justify-between">
                                  <span className="text-xs font-semibold text-white">{item.domain}</span>
                                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-blue-500/10 text-sky-300 border border-blue-500/20">
                                    {item.tag}
                                  </span>
                                </div>
                                <p className="text-xs text-slate-400 leading-relaxed">{item.focus}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {activeConsoleTab === 'mitre' && (
                        <div className="space-y-3">
                          <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                            <span>EXAMPLE SIGMA DETECTION SPECIFICATION</span>
                            <span className="text-sky-400">MITRE ATT&amp;CK MAPPED</span>
                          </div>
                          <div className="p-3.5 rounded-xl bg-[#050A18] border border-slate-800 font-mono text-xs text-slate-300 space-y-1 overflow-x-auto">
                            <div className="text-slate-500"># Sample Detection Engineering Specification</div>
                            <div>
                              <span className="text-sky-400">title:</span> Suspicious Encoded PowerShell Execution
                            </div>
                            <div>
                              <span className="text-sky-400">logsource:</span> product: windows | service: sysmon
                            </div>
                            <div>
                              <span className="text-sky-400">tags:</span> [attack.execution, attack.t1059.001]
                            </div>
                            <div>
                              <span className="text-sky-400">detection:</span>
                            </div>
                            <div className="pl-4 text-slate-300">
                              CommandLine|contains: [&apos;-enc&apos;, &apos;-EncodedCommand&apos;, &apos;FromBase64String&apos;]
                            </div>
                            <div>
                              <span className="text-sky-400">level:</span>{' '}
                              <span className="text-amber-300">high // prioritized for analyst review</span>
                            </div>
                          </div>
                          <p className="text-xs text-slate-400">
                            CYVANTA translates raw system logs into structured, low-noise detections mapped to documented adversary behaviors.
                          </p>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* 2. ABOUT US SECTION */}
          <section id="about" className="py-20 lg:py-28 border-b border-slate-800/70 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-16">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
                <div className="lg:col-span-5 space-y-4">
                  <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                    <span className="w-2 h-2 rounded-full bg-sky-400" />
                    <span>About CYVANTA SECURITY</span>
                  </div>
                  <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight leading-tight">
                    Security Is Not Optional. It&apos;s Essential.
                  </h2>
                  <p className="text-sm font-mono text-slate-400 pt-1">
                    &ldquo;Securing Your Digital Future.&rdquo;
                  </p>
                </div>

                <div className="lg:col-span-7 space-y-4 text-slate-300 text-base leading-relaxed">
                  <p>
                    As organizations across Uzbekistan and Central Asia accelerate their digital transformation,
                    their exposure to operational cyber risks grows alongside their infrastructure. Yet many small
                    and medium-sized businesses face a difficult gap: enterprise security suites are often prohibitively
                    complex, while basic IT maintenance leaves critical blind spots unaddressed.
                  </p>
                  <p>
                    <strong className="text-white font-semibold">CYVANTA SECURITY</strong> is focused on making
                    professional cybersecurity accessible, transparent, and practical for businesses in Central Asia.
                    We begin with hands-on cybersecurity services—helping organizations understand their current posture,
                    remediate foundational weaknesses, and establish reliable security monitoring—while laying the
                    engineering groundwork for future security automation tools and platform capabilities.
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {[
                  {
                    number: '01',
                    title: 'Proactive Security',
                    icon: Shield,
                    description:
                      'Identifying architectural weaknesses, misconfigurations, and access risks early—before they escalate into disruptive business incidents.'
                  },
                  {
                    number: '02',
                    title: 'Continuous Improvement',
                    icon: RefreshCw,
                    description:
                      'Treating cybersecurity as an ongoing operational discipline through iterative hardening, log visibility tuning, and employee education.'
                  },
                  {
                    number: '03',
                    title: 'Trusted Partnership',
                    icon: ShieldCheck,
                    description:
                      'Communicating findings with complete candor and clarity—no exaggerated threat claims, no unnecessary jargon, and no hidden complexity.'
                  }
                ].map((principle) => {
                  const IconComponent = principle.icon;
                  return (
                    <div
                      key={principle.title}
                      className="p-6 sm:p-7 rounded-2xl clay-card bg-[#080F23] border border-slate-800/90 hover:border-sky-500/40 transition-all flex flex-col justify-between"
                    >
                      <div className="space-y-4">
                        <div className="flex items-center justify-between">
                          <div className="clay-icon w-11 h-11 rounded-xl bg-blue-600/10 border border-blue-500/30 flex items-center justify-center text-sky-400">
                            <IconComponent className="w-5 h-5" />
                          </div>
                          <span className="text-xs font-mono text-slate-500">PRINCIPLE // {principle.number}</span>
                        </div>
                        <h3 className="text-xl font-bold text-white">{principle.title}</h3>
                        <p className="text-sm text-slate-300 leading-relaxed">{principle.description}</p>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="p-6 sm:p-8 rounded-2xl clay-card bg-[#070D1E] border border-slate-800/90 space-y-6">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4">
                  <div>
                    <h3 className="text-lg font-bold text-white">Organizations We Support</h3>
                    <p className="text-xs sm:text-sm text-slate-400">
                      Tailored cybersecurity engagement models for key sectors in Uzbekistan and Central Asia
                    </p>
                  </div>
                  <span className="text-xs font-mono text-sky-400">5 CORE SECTORS</span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                  {TARGET_SECTORS.map((sector) => {
                    const IconComp = sector.icon;
                    return (
                      <div
                        key={sector.title}
                        className="p-4 rounded-xl clay-card bg-[#0A1329] border border-slate-800/80 space-y-2.5"
                      >
                        <IconComp className="w-5 h-5 text-sky-400" />
                        <h4 className="text-sm font-semibold text-white leading-snug">{sector.title}</h4>
                        <p className="text-xs text-slate-400 leading-relaxed">{sector.desc}</p>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>

          {/* 3. OUR SERVICES SECTION */}
          <section id="services" className="py-20 lg:py-28 border-b border-slate-800/70 bg-[#050A19]/60 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-12">
              <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
                <div className="space-y-3 max-w-2xl">
                  <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                    <span className="w-2 h-2 rounded-full bg-sky-400" />
                    <span>Our Services</span>
                  </div>
                  <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
                    Focused Cybersecurity Services for Practical Defense
                  </h2>
                  <p className="text-base text-slate-300">
                    We deliver structured, hands-on security engagements designed to give your organization clear
                    visibility, stronger technical controls, and well-prepared staff.
                  </p>
                </div>
                <div className="text-xs font-mono text-slate-400 bg-slate-900/90 border border-slate-800 px-4 py-2.5 rounded-lg">
                  Select any service card to inspect scope &amp; deliverables
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                {SERVICES_DATA.map((service) => {
                  const IconComponent = service.icon;
                  const isResourceDependent = service.availability === 'Resource-Dependent';
                  return (
                    <div
                      key={service.id}
                      className={`rounded-2xl clay-card bg-[#080F23] border transition-all duration-200 flex flex-col justify-between p-6 sm:p-7 ${
                        isResourceDependent
                          ? 'border-amber-500/30 hover:border-amber-400/60 md:col-span-2 lg:col-span-1'
                          : 'border-slate-800/90 hover:border-sky-500/50'
                      }`}
                    >
                      <div className="space-y-5">
                        <div className="flex items-center justify-between gap-2">
                          <div className="clay-icon w-11 h-11 rounded-xl bg-blue-600/10 border border-blue-500/30 flex items-center justify-center text-sky-400">
                            <IconComponent className="w-5 h-5" />
                          </div>
                          <span
                            className={`text-[11px] font-mono px-2.5 py-1 rounded-full border ${
                              isResourceDependent
                                ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                                : 'bg-sky-500/10 text-sky-300 border-sky-500/30'
                            }`}
                          >
                            {service.availability}
                          </span>
                        </div>

                        <div>
                          <div className="text-[11px] font-mono text-slate-500 mb-1">{service.code}</div>
                          <h3 className="text-xl font-bold text-white">{service.title}</h3>
                          <p className="mt-2 text-sm text-slate-300 leading-relaxed">{service.shortDesc}</p>
                        </div>

                        <div className="pt-2 border-t border-slate-800/80">
                          <div className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-3">
                            Key Capabilities
                          </div>
                          <ul className="space-y-2">
                            {service.capabilities.map((cap) => (
                              <li key={cap} className="flex items-start gap-2.5 text-sm text-slate-200">
                                <CheckCircle2 className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                                <span>{cap}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        {service.availabilityNote && (
                          <div
                            className={`clay-card p-3 rounded-xl border text-xs leading-relaxed ${
                              isResourceDependent
                                ? 'bg-amber-950/30 border-amber-500/30 text-amber-200'
                                : 'bg-slate-900/90 border-slate-800 text-slate-400'
                            }`}
                          >
                            <div className="flex items-start gap-2">
                              <Info className="w-4 h-4 shrink-0 mt-0.5 text-sky-400" />
                              <span>{service.availabilityNote}</span>
                            </div>
                          </div>
                        )}
                      </div>

                      <div className="pt-6 mt-6 border-t border-slate-800/80 flex items-center justify-between gap-3">
                        <button
                          type="button"
                          onClick={() => setSelectedService(service)}
                          className="liquid-glass text-xs font-semibold text-sky-400 hover:text-sky-300 inline-flex items-center gap-1.5"
                        >
                          <span>View Scope &amp; Deliverables</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSelectServiceForInquiry(service.title)}
                          className="liquid-glass px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 transition-colors"
                        >
                          Inquire
                        </button>
                      </div>
                    </div>
                  );
                })}

                <div className="rounded-2xl clay-card bg-gradient-to-b from-[#0B1530] to-[#080F23] border border-slate-800 p-6 sm:p-7 flex flex-col justify-between">
                  <div className="space-y-4">
                    <div className="flex items-center justify-between">
                      <div className="clay-icon w-11 h-11 rounded-xl bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-400">
                        <Layers className="w-5 h-5" />
                      </div>
                      <span className="text-[11px] font-mono px-2.5 py-1 rounded-full bg-slate-900 text-slate-300 border border-slate-700">
                        Service &amp; Platform Architecture
                      </span>
                    </div>
                    <h3 className="text-xl font-bold text-white">Transparent Scope &amp; Live SOC Foundation</h3>
                    <p className="text-sm text-slate-300 leading-relaxed">
                      CYVANTA SECURITY pairs hands-on consulting with a modular monitoring foundation supporting
                      authorized Wazuh deployments and passive lab sensors.
                    </p>
                    <div className="p-3.5 rounded-xl bg-[#060B19] border border-slate-800/90 space-y-2 text-xs text-slate-300">
                      <div className="font-mono text-sky-400 uppercase">Incident Response Policy</div>
                      <p className="text-slate-400 leading-relaxed">
                        Advanced incident response services are provided only when qualified specialists and
                        appropriate resources are available.
                      </p>
                    </div>
                  </div>
                  <div className="pt-6 mt-6 border-t border-slate-800/80 flex flex-col gap-2">
                    <button
                      type="button"
                      onClick={() => setActivePortalView('soc')}
                      className="liquid-glass w-full py-2.5 px-4 rounded-lg text-xs font-mono uppercase text-sky-300 bg-slate-900 hover:bg-slate-800 border border-sky-500/30 transition-colors flex items-center justify-center gap-2"
                    >
                      <Activity className="w-3.5 h-3.5" />
                      <span>Inspect SOC Monitoring Dashboard</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => scrollToSection('contact')}
                      className="liquid-glass w-full py-2.5 px-4 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 transition-colors flex items-center justify-center gap-2"
                    >
                      <span>Discuss Your Security Requirements</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* 4. OUR APPROACH SECTION */}
          <section id="approach" className="py-20 lg:py-28 border-b border-slate-800/70 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-12">
              <div className="max-w-3xl space-y-3">
                <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                  <span className="w-2 h-2 rounded-full bg-sky-400" />
                  <span>Our Approach</span>
                </div>
                <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
                  A Structured 4-Step Methodology
                </h2>
                <p className="text-base text-slate-300">
                  Every engagement follows a clear, repeatable operational framework—moving from initial infrastructure
                  understanding to sustained visibility.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                {APPROACH_STEPS.map((step, index) => {
                  const isActive = activeApproachIdx === index;
                  return (
                    <button
                      key={step.number}
                      type="button"
                      onClick={() => setActiveApproachIdx(index)}
                      className={`text-left p-6 rounded-2xl clay-card border transition-all flex flex-col justify-between ${
                        isActive
                          ? 'bg-[#0C1736] border-sky-400/70 shadow-lg shadow-blue-950/40'
                          : 'bg-[#080F23] border-slate-800/90 hover:border-slate-700'
                      }`}
                    >
                      <div className="space-y-4">
                        <div className="flex items-center justify-between">
                          <span
                            className={`text-2xl font-mono font-bold ${
                              isActive ? 'text-sky-400' : 'text-slate-500'
                            }`}
                          >
                            {step.number}
                          </span>
                          <span
                            className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded ${
                              isActive
                                ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
                                : 'bg-slate-900 text-slate-500'
                            }`}
                          >
                            Step {step.number}
                          </span>
                        </div>
                        <div>
                          <h3 className="text-xl font-bold text-white">
                            {step.number} — {step.title}
                          </h3>
                          <p className="mt-2 text-sm text-slate-300 leading-relaxed">{step.description}</p>
                        </div>
                      </div>

                      <div className="pt-5 mt-5 border-t border-slate-800/80 flex items-center justify-between text-xs font-medium text-sky-400">
                        <span>{step.subtitle}</span>
                        <ChevronRight className="w-4 h-4" />
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="p-6 sm:p-8 rounded-2xl clay-card bg-[#080F23] border border-slate-800 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
                <div className="lg:col-span-5 space-y-3">
                  <div className="text-xs font-mono text-sky-400 uppercase tracking-wider">
                    PHASE {APPROACH_STEPS[activeApproachIdx].number} // {APPROACH_STEPS[activeApproachIdx].subtitle}
                  </div>
                  <h3 className="text-2xl font-bold text-white">
                    {APPROACH_STEPS[activeApproachIdx].number} — {APPROACH_STEPS[activeApproachIdx].title}
                  </h3>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    {APPROACH_STEPS[activeApproachIdx].description}
                  </p>
                  <div className="pt-2">
                    <div className="p-3.5 rounded-xl bg-[#050A18] border border-slate-800/90">
                      <span className="block text-[11px] font-mono uppercase text-sky-400">Expected Outcome</span>
                      <span className="mt-1 block text-xs sm:text-sm text-slate-200">
                        {APPROACH_STEPS[activeApproachIdx].outcome}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-7 space-y-3">
                  <div className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Key Activities During {APPROACH_STEPS[activeApproachIdx].title}
                  </div>
                  <div className="space-y-2.5">
                    {APPROACH_STEPS[activeApproachIdx].keyActivities.map((activity, idx) => (
                      <div
                        key={activity}
                        className="p-3.5 rounded-xl bg-[#0B142E] border border-slate-800 flex items-start gap-3"
                      >
                        <span className="px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-xs font-mono text-sky-400 shrink-0">
                          {APPROACH_STEPS[activeApproachIdx].number}.{idx + 1}
                        </span>
                        <span className="text-sm text-slate-200">{activity}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* 5. TECHNOLOGY AND EXPERTISE SECTION */}
          <section id="technology" className="py-20 lg:py-28 border-b border-slate-800/70 bg-[#050A19]/60 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-10">
              <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
                <div className="space-y-3 max-w-2xl">
                  <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                    <span className="w-2 h-2 rounded-full bg-sky-400" />
                    <span>Technology &amp; Expertise</span>
                  </div>
                  <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
                    Technologies &amp; Frameworks We Work With
                  </h2>
                  <p className="text-base text-slate-300">
                    Our security engineering and consulting practices are built around proven open standards,
                    operating system telemetry, and modern defensive frameworks.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {[
                    'All',
                    'SIEM & Monitoring',
                    'Detection & Frameworks',
                    'Systems & Infrastructure',
                    'Engineering & Automation'
                  ].map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setTechCategory(cat)}
                      className={`liquid-glass px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                        techCategory === cat
                          ? 'bg-blue-600 text-white border-blue-500'
                          : 'bg-[#080F23] text-slate-300 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      {cat}
                    </button>
                  ))}
                </div>
              </div>

              {/* LIVE PLATFORM SCAN CAPABILITIES — clarifies, for investors and
                  analysts, exactly which engines the running platform actively
                  executes and ingests live data from, as distinct from the
                  broader technology/framework expertise badges below. */}
              <div className="rounded-2xl clay-card border border-emerald-500/30 bg-emerald-500/5 p-6 sm:p-8 space-y-5">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-[11px] font-mono uppercase tracking-wider text-emerald-400">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                    Live in This Platform
                  </span>
                  <h3 className="text-lg sm:text-xl font-bold text-white">
                    What CYVANTA Actually Scans Right Now
                  </h3>
                </div>
                <p className="text-sm text-slate-300 max-w-3xl">
                  These four engines are wired into the running assessment pipeline below and produce the
                  live evidence (scans, traffic metadata, endpoint alerts, and the combined AI report) that
                  analysts review on this platform today. The broader technology badges further down this
                  page describe our wider engineering expertise &mdash; they are not all actively executed
                  by this specific running instance.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  {[
                    {
                      name: 'Nmap',
                      role: 'Active Network Scanning',
                      detail: 'Runs real TCP service-inventory scans against the authorized target IP and reports exactly which ports/services are open.'
                    },
                    {
                      name: 'TShark',
                      role: 'Passive Traffic Monitoring',
                      detail: 'Continuously captures live network flow & protocol metadata (DNS, TLS, DHCP, etc.) from the monitored interface in real time.'
                    },
                    {
                      name: 'Wazuh',
                      role: 'Endpoint Security (SIEM)',
                      detail: 'Connected to a live Wazuh Manager & Indexer, pulling real endpoint alerts and CIS Benchmark compliance scores.'
                    },
                    {
                      name: 'Google Gemini AI',
                      role: 'Combined Analysis Engine',
                      detail: 'Reads the sanitized Nmap, TShark, and Wazuh evidence together and produces one evidence-backed risk report.'
                    }
                  ].map((engine) => (
                    <div
                      key={engine.name}
                      className="p-4 rounded-xl clay-card bg-[#080F23] border border-emerald-500/20 space-y-1.5"
                    >
                      <div className="text-sm font-bold text-white">{engine.name}</div>
                      <div className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
                        {engine.role}
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{engine.detail}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                {filteredTech.map((tech) => (
                  <div
                    key={tech.name}
                    className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800/90 hover:border-sky-500/40 transition-all flex flex-col justify-between space-y-4"
                  >
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-mono text-sky-400 px-2.5 py-0.5 rounded bg-sky-500/10 border border-sky-500/20">
                          {tech.category}
                        </span>
                        <Terminal className="w-4 h-4 text-slate-500 shrink-0" />
                      </div>
                      <div>
                        <h3 className="text-lg font-bold text-white">{tech.name}</h3>
                        <div className="text-xs font-medium text-slate-400 mt-0.5">{tech.role}</div>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{tech.description}</p>
                    </div>
                    <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span>Technology Area</span>
                      <span className="text-sky-400">{tech.usageStatus}</span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="p-4 rounded-xl clay-card bg-slate-900/70 border border-slate-800 flex items-center gap-3 text-xs text-slate-400">
                <Info className="w-4 h-4 text-sky-400 shrink-0" />
                <span>
                  Note: The technologies and frameworks listed above represent technical focus areas our team works
                  with or plans to integrate into client workflows; they do not imply official vendor partnerships,
                  sponsorships, or formal certifications.
                </span>
              </div>
            </div>
          </section>

          {/* 6. WHY CYVANTA? SECTION */}
          <section id="why-cyvanta" className="py-20 lg:py-28 border-b border-slate-800/70 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-12">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
                <div className="lg:col-span-5 space-y-5">
                  <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                    <span className="w-2 h-2 rounded-full bg-sky-400" />
                    <span>Why CYVANTA?</span>
                  </div>
                  <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight leading-tight">
                    Built for Clarity, Practicality, and Regional Trust.
                  </h2>
                  <p className="text-base text-slate-300 leading-relaxed">
                    We believe cybersecurity consulting should empower your internal team rather than create dependency
                    on opaque jargon. Every assessment, monitoring setup, and detection rule is designed around clear
                    business value.
                  </p>

                  <div className="p-5 rounded-2xl clay-card bg-[#080F23] border border-slate-800 space-y-3">
                    <div className="text-xs font-mono uppercase tracking-wider text-sky-400">
                      Our Commitment to Honesty
                    </div>
                    <ul className="space-y-2 text-xs sm:text-sm text-slate-300">
                      <li className="flex items-start gap-2">
                        <Check className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                        <span>Clear distinction between core consulting services and future platform capabilities</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <Check className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                        <span>Direct, human-written documentation actionable by your existing IT staff</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <Check className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                        <span>Dedicated focus on businesses operating in Uzbekistan and Central Asia</span>
                      </li>
                    </ul>
                  </div>
                </div>

                <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-5">
                  {WHY_CYVANTA_ITEMS.map((item, idx) => (
                    <div
                      key={item.title}
                      className={`p-6 rounded-2xl clay-card bg-[#080F23] border border-slate-800/90 space-y-3 ${
                        idx === WHY_CYVANTA_ITEMS.length - 1 ? 'sm:col-span-2' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono text-sky-400">0{idx + 1} // ADVANTAGE</span>
                        <ShieldCheck className="w-4 h-4 text-sky-400" />
                      </div>
                      <h3 className="text-lg font-bold text-white">{item.title}</h3>
                      <p className="text-sm text-slate-300 leading-relaxed">{item.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </section>

          {/* 7. FUNCTIONAL CONTACT SECTION (Connected to FastAPI & Database Persistence) */}
          <section id="contact" className="py-20 lg:py-28 border-b border-slate-800/70 bg-[#050A19]/70 reveal-on-scroll">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
                {/* Left Column: CTA & Editable Contact Placeholders */}
                <div className="lg:col-span-5 space-y-6">
                  <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-sky-400">
                    <span className="w-2 h-2 rounded-full bg-sky-400" />
                    <span>Contact Us</span>
                  </div>
                  <h2 className="text-3xl sm:text-4xl font-bold text-white tracking-tight">
                    Let&apos;s Strengthen Your Security.
                  </h2>
                  <p className="text-base text-slate-300 leading-relaxed">
                    Whether you need an initial security posture assessment, assistance setting up centralized log
                    monitoring, or cybersecurity awareness training for your team, reach out to discuss how we can help.
                  </p>

                  <div className="space-y-4 pt-2">
                    <div className="text-xs font-mono uppercase tracking-wider text-slate-400">
                      Contact Information (Editable Placeholders)
                    </div>

                    <div className="p-4 rounded-xl clay-card bg-[#080F23] border border-slate-800 flex items-start gap-3.5">
                      <Mail className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="text-xs font-mono text-slate-400">BUSINESS INQUIRIES EMAIL</div>
                        <div className="text-sm font-medium text-white mt-0.5">
                          [contact-email@your-domain.example]
                        </div>
                        <div className="text-xs text-slate-500 mt-0.5">
                          Placeholder — replace with official corporate email address
                        </div>
                      </div>
                    </div>

                    <div className="p-4 rounded-xl clay-card bg-[#080F23] border border-slate-800 flex items-start gap-3.5">
                      <MapPin className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="text-xs font-mono text-slate-400">REGIONAL OPERATIONS</div>
                        <div className="text-sm font-medium text-white mt-0.5">
                          [City / Office Location Placeholder — Uzbekistan &amp; Central Asia]
                        </div>
                        <div className="text-xs text-slate-500 mt-0.5">
                          Placeholder — replace with registered office address when finalized
                        </div>
                      </div>
                    </div>

                    <div className="p-4 rounded-xl clay-card bg-[#080F23] border border-slate-800 flex items-start gap-3.5">
                      <Clock className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="text-xs font-mono text-slate-400">CONSULTATION HOURS</div>
                        <div className="text-sm font-medium text-white mt-0.5">
                          Monday – Friday // Standard Business Hours (UZT / UTC+5)
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Right Column: Functional Database-Backed Contact Form */}
                <div className="lg:col-span-7">
                  <div className="p-6 sm:p-8 rounded-2xl clay-card bg-[#080F23] border border-slate-800 shadow-xl">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-5 mb-6 border-b border-slate-800">
                      <div>
                        <h3 className="text-xl font-bold text-white">Service Inquiry Submission</h3>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Connected to POST /api/v1/inquiries with frontend + backend validation, rate limiting &amp;
                          database persistence
                        </p>
                      </div>
                      <span className="px-2.5 py-1 rounded text-[10px] font-mono uppercase bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                        API &amp; DB Connected
                      </span>
                    </div>

                    {formStatus === 'confirmed' && confirmedInquiry ? (
                      <div className="p-6 rounded-xl clay-card bg-[#0B1631] border border-emerald-500/40 space-y-5">
                        <div className="flex items-start gap-3">
                          <div className="clay-icon w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
                            <CheckCircle2 className="w-5 h-5" />
                          </div>
                          <div>
                            <h4 className="text-lg font-bold text-white">
                              Inquiry Stored in Database — Reference ID: {confirmedInquiry.inquiry_id}
                            </h4>
                            <p className="text-xs sm:text-sm text-slate-300 mt-1 leading-relaxed">
                              {confirmedInquiry.message}
                            </p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                          <div className="p-3.5 rounded-xl bg-[#060B19] border border-emerald-500/40 space-y-1">
                            <div className="text-[10px] uppercase text-slate-400">1. Database Persistence</div>
                            <div className="text-emerald-400 font-bold">
                              {confirmedInquiry.stored_in_database ? 'STORED IN POSTGRESQL' : 'NOT STORED'}
                            </div>
                            <div className="text-[11px] text-slate-400">
                              Record ID: {confirmedInquiry.inquiry_id} ({confirmedInquiry.status})
                            </div>
                          </div>

                          <div
                            className={`p-3.5 rounded-xl bg-[#060B19] border space-y-1 ${
                              confirmedInquiry.email_sent
                                ? 'border-emerald-500/40'
                                : 'border-amber-500/30'
                            }`}
                          >
                            <div className="text-[10px] uppercase text-slate-400">2. Email Notification</div>
                            <div
                              className={`font-bold ${
                                confirmedInquiry.email_sent ? 'text-emerald-400' : 'text-amber-300'
                              }`}
                            >
                              {confirmedInquiry.email_sent
                                ? 'EMAIL DELIVERED'
                                : `NOT SENT (${confirmedInquiry.email_status})`}
                            </div>
                            <div className="text-[11px] text-slate-400">
                              {confirmedInquiry.email_detail}
                            </div>
                          </div>
                        </div>

                        <div className="p-4 rounded-xl clay-card bg-[#060B19] border border-slate-800 space-y-2 text-xs font-mono">
                          <div className="text-emerald-400 uppercase">PostgreSQL Inquiry Record Details:</div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-slate-300 pt-1">
                            <div>
                              <span className="text-slate-500">Inquiry ID:</span> {confirmedInquiry.inquiry_id}
                            </div>
                            <div>
                              <span className="text-slate-500">Status:</span> {confirmedInquiry.status}
                            </div>
                            <div>
                              <span className="text-slate-500">Full Name:</span> {confirmedInquiry.full_name}
                            </div>
                            <div>
                              <span className="text-slate-500">Company:</span> {confirmedInquiry.company_name}
                            </div>
                            <div>
                              <span className="text-slate-500">Business Email:</span> {confirmedInquiry.business_email}
                            </div>
                            <div>
                              <span className="text-slate-500">Service:</span> {confirmedInquiry.service_of_interest}
                            </div>
                          </div>
                          <div className="text-slate-400 pt-1">
                            <span className="text-slate-500">Recorded Timestamp (UTC):</span>{' '}
                            {confirmedInquiry.created_at}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-3">
                          <button
                            type="button"
                            onClick={handleResetForm}
                            className="liquid-glass px-5 py-2.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white transition-colors"
                          >
                            Submit Another Inquiry
                          </button>
                          <button
                            type="button"
                            onClick={() => setActivePortalView('admin')}
                            className="liquid-glass px-4 py-2.5 rounded-lg text-xs font-mono bg-slate-900 hover:bg-slate-800 text-sky-300 border border-slate-700 transition-colors"
                          >
                            View in Protected Admin Portal →
                          </button>
                        </div>
                      </div>
                    ) : (
                      <form onSubmit={handleFormSubmit} noValidate className="space-y-5">
                        {formApiError && (
                          <div className="p-3.5 rounded-xl bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300">
                            {formApiError}
                          </div>
                        )}

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
                          <div>
                            <label
                              htmlFor="fullName"
                              className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2"
                            >
                              Full Name <span className="text-sky-400">*</span>
                            </label>
                            <input
                              id="fullName"
                              type="text"
                              value={formData.fullName}
                              onChange={(e) => {
                                setFormData({ ...formData, fullName: e.target.value });
                                if (formErrors.fullName) setFormErrors({ ...formErrors, fullName: '' });
                              }}
                              placeholder="e.g., Rustam Karimov"
                              className={`w-full px-4 py-2.5 rounded-lg bg-[#050A18] border text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-400 transition-colors ${
                                formErrors.fullName ? 'border-rose-500' : 'border-slate-700/80'
                              }`}
                            />
                            {formErrors.fullName && (
                              <p className="mt-1.5 text-xs text-rose-400">{formErrors.fullName}</p>
                            )}
                          </div>

                          <div>
                            <label
                              htmlFor="companyName"
                              className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2"
                            >
                              Company Name <span className="text-sky-400">*</span>
                            </label>
                            <input
                              id="companyName"
                              type="text"
                              value={formData.companyName}
                              onChange={(e) => {
                                setFormData({ ...formData, companyName: e.target.value });
                                if (formErrors.companyName) setFormErrors({ ...formErrors, companyName: '' });
                              }}
                              placeholder="e.g., Apex Fintech Group"
                              className={`w-full px-4 py-2.5 rounded-lg bg-[#050A18] border text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-400 transition-colors ${
                                formErrors.companyName ? 'border-rose-500' : 'border-slate-700/80'
                              }`}
                            />
                            {formErrors.companyName && (
                              <p className="mt-1.5 text-xs text-rose-400">{formErrors.companyName}</p>
                            )}
                          </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
                          <div>
                            <label
                              htmlFor="businessEmail"
                              className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2"
                            >
                              Business Email <span className="text-sky-400">*</span>
                            </label>
                            <input
                              id="businessEmail"
                              type="email"
                              value={formData.businessEmail}
                              onChange={(e) => {
                                setFormData({ ...formData, businessEmail: e.target.value });
                                if (formErrors.businessEmail) setFormErrors({ ...formErrors, businessEmail: '' });
                              }}
                              placeholder="name@company.uz"
                              className={`w-full px-4 py-2.5 rounded-lg bg-[#050A18] border text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-400 transition-colors ${
                                formErrors.businessEmail ? 'border-rose-500' : 'border-slate-700/80'
                              }`}
                            />
                            {formErrors.businessEmail && (
                              <p className="mt-1.5 text-xs text-rose-400">{formErrors.businessEmail}</p>
                            )}
                          </div>

                          <div>
                            <label
                              htmlFor="serviceOfInterest"
                              className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2"
                            >
                              Service of Interest <span className="text-sky-400">*</span>
                            </label>
                            <select
                              id="serviceOfInterest"
                              value={formData.serviceOfInterest}
                              onChange={(e) =>
                                setFormData({ ...formData, serviceOfInterest: e.target.value })
                              }
                              className="w-full px-4 py-2.5 rounded-lg bg-[#050A18] border border-slate-700/80 text-sm text-white focus:outline-none focus:border-sky-400 transition-colors"
                            >
                              <option value="Security Assessment">Security Assessment</option>
                              <option value="Security Monitoring">Security Monitoring</option>
                              <option value="Security Awareness">Security Awareness</option>
                              <option value="Detection Engineering">Detection Engineering</option>
                              <option value="Incident Response Consulting">
                                Incident Response Consulting (Subject to Specialist Availability)
                              </option>
                              <option value="General Cybersecurity Inquiry">General Cybersecurity Inquiry</option>
                            </select>
                          </div>
                        </div>

                        <div>
                          <label
                            htmlFor="message"
                            className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2"
                          >
                            Message <span className="text-sky-400">*</span>
                          </label>
                          <textarea
                            id="message"
                            rows={4}
                            value={formData.message}
                            onChange={(e) => {
                              setFormData({ ...formData, message: e.target.value });
                              if (formErrors.message) setFormErrors({ ...formErrors, message: '' });
                            }}
                            placeholder="Briefly describe your infrastructure, organization size, or the security objectives you want to discuss..."
                            className={`w-full px-4 py-3 rounded-lg bg-[#050A18] border text-sm text-white placeholder-slate-500 focus:outline-none focus:border-sky-400 transition-colors ${
                              formErrors.message ? 'border-rose-500' : 'border-slate-700/80'
                            }`}
                          />
                          {formErrors.message && (
                            <p className="mt-1.5 text-xs text-rose-400">{formErrors.message}</p>
                          )}
                        </div>

                        <div className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                          <p className="text-xs text-slate-400">
                            Protected by server-side input validation and sliding-window rate limiting.
                          </p>
                          <button
                            type="submit"
                            disabled={formStatus === 'submitting'}
                            className="liquid-glass inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-60 border border-blue-500 shadow-lg shadow-blue-950/60 transition-all shrink-0"
                          >
                            <span>
                              {formStatus === 'submitting'
                                ? 'Saving Inquiry...'
                                : "Let's Strengthen Your Security."}
                            </span>
                            <ArrowRight className="w-4 h-4" />
                          </button>
                        </div>
                      </form>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </section>
        </main>
      )}

      {/* ================================================================= */}
      {/* 8. FOOTER                                                         */}
      {/* ================================================================= */}
      <footer className="relative z-10 bg-[#030611] pt-16 pb-12 text-slate-400">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-12">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-12 gap-10">
            <div className="lg:col-span-4 space-y-4">
              <div className="flex items-center gap-3">
                <CyvantaLogo className="w-8 h-8" />
                <div>
                  <span className="block text-base font-bold tracking-wider text-white">
                    CYVANTA <span className="text-sky-400">SECURITY</span>
                  </span>
                  <span className="block text-[10px] font-mono uppercase tracking-widest text-slate-400">
                    Securing Your Digital Future.
                  </span>
                </div>
              </div>
              <p className="text-sm text-slate-400 leading-relaxed">
                Professional cybersecurity services helping small and medium-sized businesses, technology teams, and
                enterprises across Uzbekistan and Central Asia understand, improve, and monitor their security posture.
              </p>
              <div className="text-xs font-mono text-sky-400">
                Advanced Cybersecurity. Built for Central Asia.
              </div>
            </div>

            <div className="lg:col-span-2 space-y-3">
              <div className="text-xs font-mono uppercase tracking-wider text-white font-semibold">
                Navigation
              </div>
              <ul className="space-y-2 text-sm">
                {[
                  { label: 'Home', id: 'home' },
                  { label: 'About Us', id: 'about' },
                  { label: 'Our Services', id: 'services' },
                  { label: 'Our Approach', id: 'approach' },
                  { label: 'Technology', id: 'technology' },
                  { label: 'Why CYVANTA?', id: 'why-cyvanta' },
                  { label: 'Contact', id: 'contact' }
                ].map((link) => (
                  <li key={link.id}>
                    <button
                      type="button"
                      onClick={() => scrollToSection(link.id)}
                      className="liquid-glass hover:text-sky-400 transition-colors"
                    >
                      {link.label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="lg:col-span-3 space-y-3">
              <div className="text-xs font-mono uppercase tracking-wider text-white font-semibold">
                Services &amp; Portals
              </div>
              <ul className="space-y-2 text-sm">
                {SERVICES_DATA.map((service) => (
                  <li key={service.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedService(service)}
                      className="liquid-glass hover:text-sky-400 transition-colors text-left"
                    >
                      {service.title}
                    </button>
                  </li>
                ))}
                <li className="pt-2 border-t border-slate-800/80">
                  <button
                    type="button"
                    onClick={() => setActivePortalView('soc')}
                    className="liquid-glass text-sky-400 hover:text-sky-300 font-mono text-xs"
                  >
                    → Live SOC Monitor Dashboard
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => setActivePortalView('admin')}
                    className="liquid-glass text-slate-300 hover:text-white font-mono text-xs"
                  >
                    → Protected Admin Portal
                  </button>
                </li>
              </ul>
            </div>

            <div className="lg:col-span-3 space-y-3">
              <div className="text-xs font-mono uppercase tracking-wider text-white font-semibold">
                Contact &amp; Channels
              </div>
              <div className="space-y-2 text-xs text-slate-400">
                <p>Email: [contact-email@your-domain.example]</p>
                <p>Region: Uzbekistan &amp; Central Asia</p>
              </div>
              <div className="pt-2">
                <div className="text-[11px] font-mono uppercase text-slate-500 mb-2">
                  Social Media Placeholders
                </div>
                <div className="flex flex-wrap gap-2">
                  {['LinkedIn', 'Telegram', 'GitHub'].map((platform) => (
                    <button
                      key={platform}
                      type="button"
                      onClick={() => scrollToSection('contact')}
                      className="liquid-glass px-3 py-1.5 rounded-lg text-xs font-mono bg-[#080F23] hover:bg-slate-800 text-slate-300 border border-slate-800 transition-colors"
                      title={`Placeholder for ${platform} profile link`}
                    >
                      {platform} [Placeholder]
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          <div className="pt-8 border-t border-slate-800/80 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
            <div>
              © {new Date().getFullYear()} CYVANTA SECURITY. All rights reserved. Full-stack cybersecurity services
              platform for Central Asia.
            </div>
            <div className="font-mono text-slate-400">
              Securing Your Digital Future.
            </div>
          </div>
        </div>
      </footer>

      {/* ================================================================= */}
      {/* SERVICE DETAIL MODAL                                              */}
      {/* ================================================================= */}
      {selectedService && (
        <div
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto"
          role="dialog"
          aria-modal="true"
          aria-labelledby="modal-service-title"
        >
          <div className="clay-card relative w-full max-w-2xl rounded-2xl bg-[#080F23] border border-slate-700 shadow-2xl p-6 sm:p-8 space-y-6 my-8">
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <div className="text-xs font-mono text-sky-400">{selectedService.code} // SERVICE SPECIFICATION</div>
                <h3 id="modal-service-title" className="text-2xl font-bold text-white mt-1">
                  {selectedService.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedService(null)}
                aria-label="Close modal"
                className="liquid-glass p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <p className="text-sm text-slate-300 leading-relaxed">{selectedService.overview}</p>

            {selectedService.availabilityNote && (
              <div className="p-3.5 rounded-xl bg-amber-950/30 border border-amber-500/30 text-xs text-amber-200 leading-relaxed">
                {selectedService.availabilityNote}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
              <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2.5">
                <div className="text-xs font-mono uppercase text-sky-400">Included Capabilities</div>
                <ul className="space-y-1.5 text-xs text-slate-200">
                  {selectedService.capabilities.map((cap) => (
                    <li key={cap} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
                      <span>{cap}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2.5">
                <div className="text-xs font-mono uppercase text-sky-400">Typical Deliverables</div>
                <ul className="space-y-1.5 text-xs text-slate-200">
                  {selectedService.deliverables.map((del) => (
                    <li key={del} className="flex items-start gap-2">
                      <ArrowRight className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
                      <span>{del}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="clay-card p-4 rounded-xl bg-[#050A18] border border-slate-800 space-y-2">
              <div className="text-xs font-mono uppercase text-slate-400">Ideal For</div>
              <ul className="space-y-1 text-xs text-slate-300">
                {selectedService.idealFor.map((item) => (
                  <li key={item}>• {item}</li>
                ))}
              </ul>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-end gap-3 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setSelectedService(null)}
                className="liquid-glass px-4 py-2.5 rounded-lg text-xs font-semibold text-slate-300 bg-slate-900 hover:bg-slate-800 border border-slate-700"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => handleSelectServiceForInquiry(selectedService.title)}
                className="liquid-glass px-5 py-2.5 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500"
              >
                Request {selectedService.title} Consultation
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
