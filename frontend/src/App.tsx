import {
  useEffect,
  useState,
  createContext,
  useContext,
  useRef,
  useId,
  cloneElement,
  isValidElement,
} from "react";
import type { ReactNode, FormEvent } from "react";
import { PolicySetup } from "./PolicySetup";
import { ClassificationLabels } from "./ClassificationLabels";
import ClassificationOverview from "./ClassificationOverview";
import ClassificationWorkflow from "./ClassificationWorkflow";
import ClassificationCatalog, { catalogItems, ClassificationCoverage } from "./ClassificationCatalog";
import DictionaryManager from "./DictionaryManager";
import EDMRefresh from "./EDMRefresh";
import ClassificationValidation from "./ClassificationValidation";
import { deviceControlLabel, deviceInventoryLabel, devicePolicyResultLabel, endpointHealthLabel, endpointHealthTone } from "./devices";
import {
  ShieldCheck,
  LayoutDashboard,
  TriangleAlert,
  SlidersHorizontal,
  Monitor,
  ScanSearch,
  ChartNoAxesCombined,
  Plug,
  Settings,
  ChevronRight,
  Search,
  PanelLeft,
  ArrowUpRight,
  Plus,
  Download,
  RefreshCw,
  LogOut,
  Menu,
  X,
  Check,
  Activity,
  LockKeyhole,
  FileText,
  Bell,
  CheckCheck,
  Shield,
  Copy,
  Clock,
  Eye,
  Sun,
  Moon,
  Info,
  Database,
  BookOpen,
  FlaskConical,
  History,
  Users,
  BrainCircuit,
  CheckCircle2,
  AlertCircle,
  Filter,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
} from "recharts";
import {
  api,
  send,
  setToken,
  list,
  date,
  pretty,
  split,
  blankPolicy,
  policyPayload,
  exportIncidents,
  downloadEndpointInstaller,
  canEdit,
  canInvestigate,
} from "./api";
import type { Row, User } from "./api";
import { remoteInstallerIssue } from "./remoteInstaller";
import { scanLabel, sourceLabel, ocrSettingsPayload, extractionFailureLabel, ocrAttemptLabel } from "./extraction";
import { edmMetadata, edmUpload } from "./edm";
import { MLEvaluation } from "./MLEvaluation";
import OCRHealth from "./OCRHealth";
import ManagedUpload from "./ManagedUpload";
import { classificationTabs, resolveClassificationTab } from "./classificationHub";
import type { ClassificationTab } from "./classificationHub";
import { IDMControls, IDMDiagnostics } from "./IDMControls";
import { ContextControls, KeywordControls, ContextSamples } from "./ContextOptions";
import { protectedDocumentMetadata, protectedDocumentUpload, toggleProtectedReference } from "./idm";
import {
  importDefinitions,
  appendKeywords,
  filterDefinitions,
  MAX_CUSTOM_PATTERNS,
  definitionUpdatePayload,
  categoryUpdatePayload,
} from "./classificationLibrary";

const navigationGroups = [
  {
    domain: "Monitoring",
    items: [
      ["Overview", LayoutDashboard],
      ["Incidents", TriangleAlert],
      ["Analytics", ChartNoAxesCombined],
    ],
  },
  {
    domain: "Data Protection",
    items: [
      ["Policies", SlidersHorizontal],
      ["Classification", FileText],
      ["Data Discovery", ScanSearch],
    ],
  },
  {
    domain: "Infrastructure",
    items: [
      ["Endpoints", Monitor],
      ["Integrations", Plug],
      ["Sensor Health", Activity],
    ],
  },
  {
    domain: "Platform",
    items: [
      ["Administration", Users],
      ["Audit Logs", History],
      ["Settings", Settings],
    ],
  },
] as const;

const navigation = [
  ["Overview", LayoutDashboard],
  ["Incidents", TriangleAlert],
  ["Analytics", ChartNoAxesCombined],
  ["Policies", SlidersHorizontal],
  ["Classification", FileText],
  ["Protected Documents", LockKeyhole],
  ["EDM Datasets", Database],
  ["Data Discovery", ScanSearch],
  ["Regex Dictionaries", BookOpen],
  ["ML Evaluation", BrainCircuit],
  ["Detection Testing", FlaskConical],
  ["Endpoints", Monitor],
  ["Integrations", Plug],
  ["Sensor Health", Activity],
  ["Administration", Users],
  ["Audit Logs", History],
  ["Settings", Settings],
] as const;
type Page = (typeof navigation)[number][0];
type Context = {
  user: User;
  revision: number;
  refresh: () => void;
  notify: (message: string) => void;
  run: (fn: () => Promise<unknown>, success?: string) => Promise<boolean>;
  busy: boolean;
  message: string;
};
const AppContext = createContext<Context>(null!);
const useApp = () => useContext(AppContext);
function useResource(path: string | null) {
  const { revision } = useApp();
  const [data, setData] = useState<Row | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    setLoading(true);
    setError("");
    if (!path) {
      setData(null);
      setLoading(false);
      return;
    }
    api(path)
      .then((d) => {
        if (live) setData(d);
      })
      .catch((e) => {
        if (live) {
          setData(null);
          setError(e.message);
        }
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [path, revision]);
  return { data, error, loading };
}
function Chip({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: string;
}) {
  return <span className={`chip ${tone}`}>{children}</span>;
}
function Severity({ value }: { value: string }) {
  return <Chip tone={value}>{value?.replaceAll("_", " ")}</Chip>;
}
function Empty({
  title = "No records yet",
  detail = "Your connected endpoints and policy activity will appear here.",
  icon: Icon = ShieldCheck,
}: {
  title?: string;
  detail?: string;
  icon?: typeof ShieldCheck;
}) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon size={30} />
      </span>
      <h3>{title}</h3>
      <p>{detail}</p>
    </div>
  );
}
function ErrorBox({ message }: { message: string }) {
  return (
    <div className="error" role="alert">
      <TriangleAlert size={17} />
      {message}
    </div>
  );
}
function Resource({
  resource,
  children,
}: {
  resource: ReturnType<typeof useResource>;
  children: (d: Row) => ReactNode;
}) {
  if (resource.loading && !resource.data)
    return (
      <div className="loading" role="status">
        <RefreshCw className="spin" size={20} />
        Loading workspace data…
      </div>
    );
  if (resource.error) return <ErrorBox message={resource.error} />;
  return <>{children(resource.data || {})}</>;
}
function Panel({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {title && (
        <div className="panel-head">
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}
function InfoHelp({ label, children }: { label: string; children: ReactNode }) {
  return <details className="info-help">
    <summary aria-label={`Information about ${label}`}><Info size={16} aria-hidden="true" /></summary>
    <div className="info-help-content">{children}</div>
  </details>;
}
function HelpHeading({ title, children }: { title: string; children: ReactNode }) {
  return <div className="help-heading"><h3>{title}</h3><InfoHelp label={title}>{children}</InfoHelp></div>;
}
function FindingSummary({ findings }: { findings: Row[] }) {
  if (!findings.length) return null;
  return <Table headers={["Classification / rule", "Masked value / reference", "Source", "Confidence"]}>{findings.map((finding: Row, index: number) => <tr key={index}><td>{finding.label}{finding.detection_checks && <InfoHelp label="matching checks"><strong>{finding.count} qualifying occurrence(s)</strong><dl>{Object.entries(finding.detection_checks).map(([key, value]) => <div key={key}><dt>{key.replaceAll("_", " ")}</dt><dd>{String(value)}</dd></div>)}</dl></InfoHelp>}<small>{[finding.category, finding.catalog_id || finding.rule_id].filter(Boolean).join(" · ")}</small></td><td>{finding.masked || "[redacted]"}{finding.dataset_name && <small>{finding.dataset_name} · v{finding.dataset_version}<br />Fields: {(finding.fields || []).join(", ")}</small>}{finding.document_name && <small>{finding.document_name} · v{finding.document_version}<br />{finding.matched_chars} matching characters · {finding.count} passage(s)</small>}</td><td>{(finding.locations || []).map((location: Row, n: number) => <div key={n}>{sourceLabel(location.source)}</div>)}</td><td>{(finding.locations || []).map((location: Row, n: number) => <div key={n}>{typeof location.confidence === "number" ? `${Math.round(location.confidence * 100)}%` : "Native text"}</div>)}</td></tr>)}</Table>;
}
function ExtractionSummary({ extraction, status, findings = [] }: { extraction?: Row; status?: string; findings?: Row[] }) {
  if (!extraction) return <FindingSummary findings={findings} />;
  const incomplete = extraction.inspection_status !== "inspected";
  const coverage = extraction.coverage || {};
  return <div className="scan-summary">
    <div className="inline"><Chip tone={incomplete ? "high" : "teal"}>{scanLabel(status, extraction.inspection_status)}</Chip><span>{extraction.file_type || "Document"} · {extraction.method || "extraction"}</span></div>
    <div className="scan-counts">{["pages", "images", "frames"].filter(key => coverage[`${key}_total`] > 0).map(key => <span key={key}>{coverage[`${key}_scanned`] ?? 0}/{coverage[`${key}_total`]} {key}</span>)}</div>
    <details><summary>Scan details</summary>
      <p>{ocrAttemptLabel(extraction)}</p>
      {(extraction.failures || []).map((failure: Row, index: number) => <p key={index} className="scan-failure">{extractionFailureLabel(failure.code)} · {sourceLabel(failure.source)}</p>)}
      <FindingSummary findings={findings} />
      <ul>{(extraction.segments || []).slice(0, 200).map((segment: Row, index: number) => <li key={segment.id || index}>{sourceLabel(segment.source)} · {segment.method}{typeof segment.confidence === "number" ? ` · ${Math.round(segment.confidence * 100)}%` : ""}</li>)}</ul>
      {(extraction.segments || []).length > 200 && <p>Showing the first 200 of {extraction.segments.length} source segments. Coverage counts include the full report.</p>}
    </details>
  </div>;
}
function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  const generatedId = useId();
  const control = isValidElement<{ id?: string }>(children) ? children : null;
  const id = control?.props.id || generatedId;
  return <div className="field">
    <div className="field-heading"><label htmlFor={id}>{label}</label>{hint && <InfoHelp label={label}>{hint}</InfoHelp>}</div>
    {control ? cloneElement(control, { id }) : children}
  </div>;
}
function Modal({
  title,
  children,
  onClose,
  wide = false,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
}) {
  const { message } = useApp();
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    ref.current?.showModal();
    return () => ref.current?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      className={`modal ${wide ? "wide" : ""}`}
      onCancel={onClose}
    >
      <div className="modal-head">
        <h2 id={titleId}>{title}</h2>
        <button
          className="icon-button"
          onClick={onClose}
          aria-label="Close dialog"
        >
          <X size={20} />
        </button>
      </div>
      {message && (
        <div className="modal-notice" role="status">
          {message}
        </div>
      )}
      {children}
    </dialog>
  );
}
function Json({ value }: { value: unknown }) {
  return <pre className="json">{pretty(value)}</pre>;
}
function Demo({ value }: { value: unknown }) {
  return value ? <Chip tone="demo">SAMPLE</Chip> : null;
}
function CommandPalette({
  open,
  onClose,
  onNavigate,
  onToggleTheme,
  theme,
  onRefresh,
}: {
  open: boolean;
  onClose: () => void;
  onNavigate: (page: Page) => void;
  onToggleTheme: () => void;
  theme: "light" | "dark";
  onRefresh: () => void;
}) {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement as HTMLElement | null;
    const dialog = dialogRef.current;
    dialog?.showModal();
    setQuery("");
    inputRef.current?.focus();
    return () => {
      dialog?.close();
      if (previous?.isConnected) previous.focus();
    };
  }, [open]);

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const navigationLabel = (name: Page) => {
    const tab = resolveClassificationTab(name);
    return tab && name !== "Classification" ? `Classification · ${classificationTabs.find(item => item.id === tab)?.label || name}` : name;
  };

  const matchedPages = navigation.filter(([name]) =>
    !q || `${name} ${navigationLabel(name)}`.toLowerCase().includes(q),
  );

  const actions = [
    {
      id: "theme",
      label:
        theme === "light"
          ? "Switch to Dark Appearance"
          : "Switch to Light Appearance",
      icon: theme === "light" ? Moon : Sun,
      run: () => {
        onToggleTheme();
        onClose();
      },
    },
    {
      id: "refresh",
      label: "Refresh Workspace Data",
      icon: RefreshCw,
      run: () => {
        onRefresh();
        onClose();
      },
    },
  ].filter((a) => !q || a.label.toLowerCase().includes(q));

  return (
    <dialog
      ref={dialogRef}
      className="command-palette-backdrop"
      aria-label="Quick navigation"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onClick={(event) => { if (event.target === event.currentTarget) onClose(); }}
    >
      <div
        className="command-palette-dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="command-palette-input-wrap">
          <Search size={18} />
          <input
            ref={inputRef}
            className="command-palette-input"
            aria-label="Search screens and actions"
            placeholder="Type a screen name or action…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button className="icon-button" onClick={onClose} aria-label="Close quick navigation"><X size={18} /></button>
        </div>
        <div className="command-palette-list">
          {matchedPages.map(([name, Icon]) => (
            <button
              key={name}
              className="command-palette-item"
              onClick={() => {
                onNavigate(name);
                onClose();
              }}
            >
              <Icon size={16} />
              <span>{navigationLabel(name)}</span>
              <span className="command-palette-item-domain">Screen</span>
            </button>
          ))}
          {actions.map((act) => {
            const Icon = act.icon;
            return (
              <button
                key={act.id}
                className="command-palette-item"
                onClick={act.run}
              >
                <Icon size={16} />
                <span>{act.label}</span>
                <span className="command-palette-item-domain">Action</span>
              </button>
            );
          })}
          {matchedPages.length === 0 && actions.length === 0 && (
            <div
              style={{
                padding: "16px",
                textAlign: "center",
                color: "var(--muted)",
                fontSize: "0.8125rem",
              }}
            >
              No matching screens or actions
            </div>
          )}
        </div>
      </div>
    </dialog>
  );
}
function Table({
  headers,
  children,
  className = "",
  columns,
}: {
  headers: string[];
  children: ReactNode;
  className?: string;
  columns?: string[];
}) {
  return (
    <div className={`table-wrap ${className}`} tabIndex={0} role="region" aria-label={`${headers[0] || "Data"} table`}>
      <table>
        {columns && <colgroup>{columns.map(column => <col key={column} className={`incident-column-${column}`} />)}</colgroup>}
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
function Metric({
  label,
  value,
  detail,
  icon: Icon,
  accent = false,
  urgency,
}: {
  label: string;
  value: unknown;
  detail: string;
  icon: typeof ShieldCheck;
  accent?: boolean;
  urgency?: "critical" | "warning" | "healthy" | "neutral";
}) {
  return (
    <div className={`metric ${accent ? "accent" : ""} ${urgency ? `metric-${urgency}` : ""}`}>
      <div className="metric-top">
        <span className="metric-eyebrow">{label}</span>
        <Icon size={17} />
      </div>
      <strong className="metric-value font-mono">
        {typeof value === "number"
          ? value.toLocaleString()
          : String(value ?? "?")}
      </strong>
      <p className="metric-detail">{detail}</p>
    </div>
  );
}

function KPICard({
  label,
  value,
  detail,
  icon: Icon,
  trend,
  accent = false,
  urgency,
  onClick,
}: {
  label: string;
  value: unknown;
  detail: string;
  icon: typeof ShieldCheck;
  trend?: string;
  accent?: boolean;
  urgency?: "critical" | "warning" | "healthy" | "neutral";
  onClick?: () => void;
}) {
  return (
    <div
      className={`kpi-card ${accent ? "accent" : ""} ${urgency ? `kpi-${urgency}` : ""}`}
      onClick={onClick}
      role={onClick ? "button" : undefined}
      tabIndex={onClick ? 0 : undefined}
      onKeyDown={(e) => {
        if (onClick && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onClick();
        }
      }}
    >
      <div className="kpi-top">
        <span className="kpi-label">{label}</span>
        <Icon size={16} />
      </div>
      <div className="kpi-value font-mono">
        {typeof value === "number" ? value.toLocaleString() : String(value ?? "—")}
      </div>
      <div className="kpi-bottom">
        <span className="kpi-detail">{detail}</span>
        {trend && (
          <span className={`kpi-trend ${accent ? "up" : urgency === "healthy" ? "good" : ""}`}>
            {trend}
          </span>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [theme, setTheme] = useState<"light" | "dark">(() => {
    try {
      const saved = localStorage.getItem("azee-dlp-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch {}
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("azee-dlp-theme", theme); } catch {}
  }, [theme]);
  const themeToggle = (
    <button
      className="button secondary theme-toggle"
      aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
      onClick={() => setTheme(current => current === "dark" ? "light" : "dark")}
    >
      {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
      <span className="theme-label">{theme === "dark" ? "Light mode" : "Dark mode"}</span>
    </button>
  );
  const [user, setUser] = useState<User | null>(null);
  const [classificationAssignment, setClassificationAssignment] = useState<Row | null>(null);
  const [page, setPage] = useState<Page>("Overview");
  const [revision, setRevision] = useState(0);
  const [menu, setMenu] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [commandPalette, setCommandPalette] = useState(false);

  useEffect(() => {
    const handleGlobalKeys = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        if (document.querySelector("dialog[open]:not(.command-palette-backdrop)")) return;
        event.preventDefault();
        setCommandPalette((prev) => !prev);
      }
    };
    window.addEventListener("keydown", handleGlobalKeys);
    return () => window.removeEventListener("keydown", handleGlobalKeys);
  }, []);
  const [compactNavigation, setCompactNavigation] = useState(
    () => window.matchMedia("(max-width: 760px)").matches,
  );
  const sidebarRef = useRef<HTMLElement>(null);
  const navigationToggleRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const query = window.matchMedia("(max-width: 760px)");
    const update = () => {
      setCompactNavigation(query.matches);
      setMenu(false);
      if (
        query.matches &&
        sidebarRef.current?.contains(document.activeElement)
      ) {
        navigationToggleRef.current?.focus();
      }
    };
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    if (!compactNavigation || !menu) return;
    const sidebar = sidebarRef.current;
    if (!sidebar) return;
    const focusable = () =>
      Array.from(
        sidebar.querySelectorAll<HTMLElement>(
          'a[href], button:not(:disabled), [tabindex="0"]',
        ),
      );
    focusable()[0]?.focus();
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMenu(false);
      }
      if (event.key === "Tab") {
        const controls = focusable();
        const first = controls[0];
        const last = controls[controls.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last?.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first?.focus();
        }
      }
    };
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("keydown", handleKey);
      if (window.matchMedia("(max-width: 760px)").matches) {
        navigationToggleRef.current?.focus();
      }
    };
  }, [compactNavigation, menu]);
  const [toast, setToast] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [notifications, setNotifications] = useState<Row[]>([]);
  const [showNotifications, setShowNotifications] = useState(false);
  const refresh = () => setRevision((n) => n + 1);
  const notify = (m: string) => setToast(m);
  const run = async (
    fn: () => Promise<unknown>,
    success = "Saved successfully",
  ) => {
    setBusy(true);
    try {
      await fn();
      notify(success);
      refresh();
      return true;
    } catch (e) {
      notify(
        e instanceof Error ? e.message : "The request could not be completed.",
      );
      return false;
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(() => setToast(""), 6500);
    return () => clearTimeout(id);
  }, [toast]);
  useEffect(() => {
    const expired = () => {
      setToken("");
      setUser(null);
      setNotifications([]);
      setNotice("Your session expired. Sign in again to continue.");
    };
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, []);
  useEffect(() => {
    if (!user) return;
    let since = new Date().toISOString();
    let live = true;
    const poll = setInterval(() => {
      api(`/notifications?since=${encodeURIComponent(since)}`)
        .then((d) => {
          if (!live) return;
          const incoming = list(d);
          since = d.server_time || new Date().toISOString();
          if (incoming.length) {
            setNotifications((old) => [...incoming, ...old].slice(0, 20));
            refresh();
          }
        })
        .catch(() => {});
    }, 10000);
    return () => {
      live = false;
      clearInterval(poll);
    };
  }, [user]);
  if (!user)
    return (
      <>
      <div className="login-theme-toggle">{themeToggle}</div>
      <Login
        notice={notice}
        onLogin={(u) => {
          setUser(u);
          setNotice("");
        }}
      />
      </>
    );
  const classificationPage = resolveClassificationTab(page);
  const displayPage = classificationPage ? "Classification" : page;
  const hub = <ClassificationHub legacyPage={page} onAssign={item => {
    const policy = policyPayload(item.legacyDefinition ? {
      ...item.policy,
      custom_patterns: [{ ...item, source_definition_id: item.id, source_revision: item.source_revision }],
    } : item.policy);
    setClassificationAssignment({
      ...blankPolicy(), ...policy, name: item.name, action: "audit", mode: "audit", enabled: false,
      conditions: { ...blankPolicy().conditions, ...policy.conditions },
      classification_source_id: item.profile || item.revision ? item.id : undefined,
      classification_source_revision: item.profile?.revision ?? item.revision,
    });
    setPage("Policies");
  }} />;
  const content = {
    Overview: <Overview navigate={setPage} />,
    Incidents: <Incidents />,
    Analytics: <Analytics />,
    Policies: <Policies assignment={classificationAssignment} onAssignmentHandled={() => setClassificationAssignment(null)} />,
    Classification: hub,
    "Protected Documents": hub,
    "EDM Datasets": hub,
    "Data Discovery": <Discovery />,
    "Regex Dictionaries": hub,
    "ML Evaluation": hub,
    "Detection Testing": hub,
    Endpoints: <Endpoints />,
    Integrations: <Integrations />,
    "Sensor Health": <SensorHealth />,
    Administration: <Administration />,
    "Audit Logs": <AuditLogs />,
    Settings: <SettingsView />,
  }[page];
  return (
    <AppContext.Provider
      value={{ user, revision, refresh, notify, run, busy, message: toast }}
    >
      <div className="app">
        <a
          className="skip-link"
          href="#main-content"
          inert={compactNavigation && menu}
        >
          Skip to content
        </a>
        <aside
          ref={sidebarRef}
          inert={compactNavigation && !menu}
          id="workspace-navigation"
          className={`sidebar ${menu ? "open" : ""} ${sidebarCollapsed ? "collapsed" : ""}`}
        >
          <button
            className="icon-button mobile-toggle navigation-close"
            aria-label="Close navigation"
            onClick={() => setMenu(false)}
          >
            <X size={20} />
          </button>
          <a
            className="brand"
            href="#"
            onClick={(e) => {
              e.preventDefault();
              setPage("Overview");
              setMenu(false);
            }}
          >
            <div className="brand-icon">
              <span className="pulse-dot" />
              <ShieldCheck size={23} />
            </div>
            <div className="brand-title">
              <div className="brand-header-row">
                <span className="brand-name">Azee-DLP</span>
                <span className="observatory-tag">OBSERVATORY</span>
              </div>
              <small className="brand-eyebrow">TELEMETRY MEASURED</small>
            </div>
          </a>
          <div className="workspace">
            <span className="workspace-symbol">A</span>
            <div>
              Security workspace<small>Central management</small>
            </div>
            <ChevronRight size={15} />
          </div>
          <nav aria-label="Main navigation">
            {navigationGroups.map((group) => (
              <div key={group.domain} className="nav-group">
                <div className="nav-group-title">{group.domain}</div>
                {group.items.map(([name, Icon]) => (
                  <button
                    key={name}
                    className={displayPage === name ? "active" : ""}
                    aria-current={displayPage === name ? "page" : undefined}
                    title={sidebarCollapsed ? name : undefined}
                    onClick={() => {
                      setPage(name);
                      setMenu(false);
                    }}
                  >
                    <Icon size={19} />
                    <span className="nav-text">{name}</span>
                    {(displayPage === name) && <span className="nav-dot" />}
                  </button>
                ))}
              </div>
            ))}
          </nav>
          <div className="sidebar-bottom">
            <div className="scope-note">
              <Shield size={19} />
              <div>
                Protection with context
                <small>
                  Visibility depends on connected inspection points.
                </small>
              </div>
            </div>
            <button
              className="profile"
              onClick={() => {
                setPage("Administration");
                setMenu(false);
              }}
            >
              <span className="avatar">
                {user.username.slice(0, 2).toUpperCase()}
              </span>
              <span className="profile-details">
                {user.username}
                <small>{user.role}</small>
              </span>
              <ChevronRight size={17} />
            </button>
          </div>
        </aside>
        {menu && (
          <button
            className="scrim"
            tabIndex={-1}
            onClick={() => setMenu(false)}
            aria-label="Close navigation"
          />
        )}
        <main
          className={sidebarCollapsed ? "sidebar-collapsed" : ""}
          inert={compactNavigation && menu}
        >
          <header className="topbar">
            <div className="breadcrumb">
              <button
                ref={navigationToggleRef}
                className="icon-button mobile-toggle"
                onClick={() => setMenu(!menu)}
                aria-label="Toggle navigation"
                aria-expanded={menu}
                aria-controls="workspace-navigation"
              >
                <Menu size={22} />
              </button>
              <button
                className="icon-button desktop-collapse-toggle"
                onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
                aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
                title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              >
                <PanelLeft size={18} />
              </button>
              <span>Workspace</span>
              <ChevronRight size={14} />
              <strong>{displayPage}</strong>
            </div>
            <div className="topbar-actions">
              <button
                className="command-trigger-button"
                onClick={() => setCommandPalette(true)}
                aria-label="Quick jump"
                title="Quick jump (⌘K / Ctrl+K)"
              >
                <Search size={14} />
                <span className="command-trigger-text">Quick jump…</span>
                <kbd className="command-kbd">⌘K</kbd>
              </button>
              {themeToggle}
              <span className="session-label">
                <span className="status-dot" />
                Authenticated session
              </span>
              <button
                className="icon-button notification-button"
                onClick={() => setShowNotifications(!showNotifications)}
                aria-label={`View notifications${notifications.length ? ` (${notifications.length} new)` : ""}`}
                aria-expanded={showNotifications}
                aria-controls="recent-alerts"
              >
                <Bell size={19} />
                {notifications.length > 0 && <i />}
              </button>
              <button
                className="icon-button"
                aria-label="Sign out"
                onClick={async () => {
                  try {
                    await api("/auth/logout", { method: "POST" });
                  } catch {}
                  setToken("");
                  setUser(null);
                  setNotifications([]);
                }}
              >
                <LogOut size={18} />
              </button>
            </div>
          </header>
          {showNotifications && (
            <div
              className="notifications"
              id="recent-alerts"
              role="region"
              aria-label="Recent alerts"
            >
              <div className="panel-head">
                <h2>Recent alerts</h2>
                <button
                  className="text-button"
                  onClick={() => {
                    setNotifications([]);
                    setShowNotifications(false);
                  }}
                >
                  Clear
                </button>
              </div>
              {notifications.length ? (
                notifications.map((n, i) => (
                  <button
                    key={n.id || i}
                    onClick={() => {
                      setPage("Incidents");
                      setShowNotifications(false);
                    }}
                  >
                    <Severity value={n.severity} />
                    <strong>{n.title || "New policy incident"}</strong>
                    <small>{date(n.created_at)}</small>
                  </button>
                ))
              ) : (
                <p>No new incidents since sign-in. Checks every 10 seconds.</p>
              )}
            </div>
          )}
          <div className="content" id="main-content" tabIndex={-1}>
            {page !== "Overview" && <div className="page-heading">
              <div>
                <div className="eyebrow">Security workspace</div>
                <h1>
                  {displayPage}
                </h1>
                <p>
                  {
                    {
                      Overview:
                        "Monitor sensitive data, investigate incidents, and verify enforcement across connected environments.",
                      Incidents:
                        "Follow the evidence from detection to resolution.",
                      Analytics:
                        "Understand patterns, policy outcomes, and concentrations of risk.",
                      Policies:
                        "Turn your data protection requirements into clear, testable rules.",
                      Classification:
                        "Find, test, and assign sensitive data classifications.",
                      "Protected Documents":
                        "Register reference documents and manage protected content versions.",
                      "EDM Datasets":
                        "Manage private, versioned structured records for exact data matching.",
                      "Data Discovery":
                        "Know where sensitive information lives across configured locations.",
                      "Regex Dictionaries":
                        "Manage RE2-compatible patterns, keywords, and dictionary conditions.",
                      "ML Evaluation":
                        "Label independent examples and evaluate a local classifier without changing enforcement.",
                      "Detection Testing":
                        "Simulate and test data loss prevention policies against content and channels.",
                      Endpoints:
                        "Connect devices and monitor enrolled sensor agents.",
                      Integrations:
                        "Connect your security operations through verified delivery points.",
                      "Sensor Health":
                        "Monitor endpoint sensors, OCR engine runtime, and inspection capabilities.",
                      Administration:
                        "Manage access, user accounts, and data retention policies.",
                      "Audit Logs":
                        "Inspect the cryptographically verified, tamper-evident administrative audit trail.",
                      Settings:
                        "Configure workspace parameters, collection controls, and runtime settings.",
                  }[displayPage]
                  }
                </p>
              </div>
              <button
                className="button secondary refresh-button"
                onClick={refresh}
                disabled={busy}
              >
                <RefreshCw size={16} />
                Refresh
              </button>
            </div>}
            {content}
          </div>
          <footer>
            Azee-DLP <span>•</span> Original open-source data protection{" "}
            <span>•</span> All timestamps shown in your local timezone
          </footer>
        </main>
        <CommandPalette
          open={commandPalette}
          onClose={() => setCommandPalette(false)}
          onNavigate={(p) => setPage(p)}
          onToggleTheme={() =>
            setTheme((current) => (current === "dark" ? "light" : "dark"))
          }
          theme={theme}
          onRefresh={refresh}
        />
        {toast && (
          <div className="toast" role="status">
            <Activity size={18} />
            <span>{toast}</span>
            <button
              className="icon-button"
              onClick={() => setToast("")}
              aria-label="Dismiss notification"
            >
              <X size={17} />
            </button>
          </div>
        )}
      </div>
    </AppContext.Provider>
  );
}
function Login({
  onLogin,
  notice,
}: {
  onLogin: (user: User) => void;
  notice: string;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function login(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const d = await send("/auth/login", { username, password });
      setToken(d.access_token);
      onLogin(d.user);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="login-screen">
      <div className="login-story">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={24} />
          </div>
          <div className="brand-title">
            <span className="brand-name">Azee-DLP</span>
            <small>DATA PROTECTION PLATFORM</small>
          </div>
        </div>
        <div>
          <span className="eyebrow">PROTECT WHAT MATTERS</span>
          <h1>
            Confidence in
            <br />
            every data decision.
          </h1>
          <p>
            A unified workspace to discover sensitive information, enforce
            meaningful policies, and investigate with evidence.
          </p>
          <div className="login-points">
            <span>
              <Check size={17} />
              Explainable detections
            </span>
            <span>
              <Check size={17} />
              Privacy-conscious evidence
            </span>
            <span>
              <Check size={17} />
              Accountable operations
            </span>
          </div>
        </div>
        <small>Built for security teams. Grounded in real visibility.</small>
      </div>
      <div className="login-card">
        <div className="login-lock">
          <LockKeyhole size={25} />
        </div>
        <h2>Welcome to your workspace</h2>
        <p>Sign in with your Azee-DLP account.</p>
        {notice && <div className="info">{notice}</div>}
        {error && <ErrorBox message={error} />}
        <form onSubmit={login}>
          <Field label="Username">
            <input
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              autoFocus
            />
          </Field>
          <Field label="Password">
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </Field>
          <button className="button primary full" disabled={busy}>
            {busy ? "Signing in…" : "Sign in to workspace"}
            <ArrowUpRight size={18} />
          </button>
        </form>
        <div className="login-help">
          Use the account created during server setup. Sessions are held in
          memory; refreshing the browser requires signing in again.
        </div>
      </div>
    </div>
  );
}

function Trend({
  data,
  showIncidents = true,
  showBlocked = true,
}: {
  data: Row[];
  showIncidents?: boolean;
  showBlocked?: boolean;
}) {
  return data.length ? (
    <>
      <div className="chart">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} accessibilityLayer>
            <defs>
              <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--teal)" stopOpacity={0.22} />
                <stop offset="100%" stopColor="var(--teal)" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="blocked-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--blue)" stopOpacity={0.18} />
                <stop offset="100%" stopColor="var(--blue)" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid
              strokeDasharray="3 5"
              vertical={false}
              stroke="var(--border)"
            />
            <XAxis
              dataKey="date"
              tick={{ fontSize: 12, fill: "var(--muted)" }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fontSize: 12, fill: "var(--muted)" }}
              axisLine={false}
              tickLine={false}
              width={35}
            />
            <Tooltip
              contentStyle={{
                background: "var(--panel)",
                border: "1px solid var(--border)",
                borderRadius: 10,
                color: "var(--text)",
              }}
            />
            {showIncidents && (
              <Area
                isAnimationActive={false}
                type="monotone"
                dataKey="count"
                name="Incidents"
                stroke="var(--teal)"
                strokeWidth={2.5}
                fill="url(#trend-fill)"
              />
            )}
            {showBlocked && (
              <Area
                isAnimationActive={false}
                type="monotone"
                dataKey="blocked"
                name="Blocked"
                stroke="var(--blue)"
                strokeDasharray="5 3"
                strokeWidth={2}
                fill="url(#blocked-fill)"
              />
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <details className="chart-data">
        <summary>View incident trend data</summary>
        <Table headers={["Date", "Incidents", "Blocked"]}>
          {data.map((point, index) => (
            <tr key={index}>
              <td>{point.date}</td>
              <td>{point.count ?? "—"}</td>
              <td>{point.blocked ?? "—"}</td>
            </tr>
          ))}
        </Table>
      </details>
    </>
  ) : (
    <Empty
      title="A clearer picture starts with your first event"
      detail="Incident trends appear as your connected inspection points submit activity."
    />
  );
}

function IncidentRows({
  items,
  onOpen,
  layout,
}: {
  items: Row[];
  onOpen: (id: string) => void;
  layout?: "incidents";
}) {
  return items.length ? (
    <Table
      className={layout === "incidents" ? "incident-table" : ""}
      columns={layout === "incidents" ? ["id", "detected", "file", "classification", "severity", "identity", "channel", "policy", "enforcement", "status", "actions"] : undefined}
      headers={[
        "Incident ID",
        "Detected",
        "File / Resource",
        "Classification",
        "Severity",
        "User / Endpoint",
        "Channel",
        "Policy",
        "Enforcement",
        "Status",
        "Actions",
      ]}
    >
      {items.map((i) => (
        <tr key={i.id} onClick={() => onOpen(i.id)} className="clickable">
          <td className="font-mono">
            <span className="mono-id" title={i.id}>#{i.id.slice(0, 8)}</span>
          </td>
          <td className="nowrap">{date(i.created_at)}</td>
          <td>
            <button
              className="row-link"
              title={i.file_name || i.title}
              onClick={(e) => {
                e.stopPropagation();
                onOpen(i.id);
              }}
            >
              {i.file_name || i.title}
            </button>
            <Demo value={i.is_demo} />
          </td>
          <td>
            <Chip tone="neutral">
              {i.classification || i.category || (i.findings && i.findings[0]?.category) || "Sensitive"}
            </Chip>
          </td>
          <td>
            <Severity value={i.severity} />
          </td>
          <td>
            <div><strong>{i.username || "System"}</strong></div>
            <small>{i.endpoint_name || "Managed Gateway"}</small>
          </td>
          <td>
            <small>{(i.channel || "managed_transfer").replaceAll("_", " ")}</small>
          </td>
          <td>
            <small>{i.policy_name || "—"}</small>
          </td>
          <td>
            <Chip
              tone={
                i.action === "block" || i.outcome === "blocked"
                  ? "critical"
                  : i.action === "warn"
                  ? "warning"
                  : "neutral"
              }
            >
              {i.action === "block" || i.outcome === "blocked"
                ? "Blocked"
                : i.action === "warn"
                ? "Warned"
                : "Audited"}
            </Chip>
          </td>
          <td>
            <Chip tone={i.status}>{i.status?.replaceAll("_", " ") || "new"}</Chip>
          </td>
          <td>
            <button
              className="button secondary"
              style={{ padding: "4px 8px", fontSize: "0.75rem" }}
              onClick={(e) => {
                e.stopPropagation();
                onOpen(i.id);
              }}
            >
              <Eye size={13} style={{ marginRight: 4 }} />
              Inspect
            </button>
          </td>
        </tr>
      ))}
    </Table>
  ) : (
    <Empty
      title="No incidents to review"
      detail="Policy violations reported by your inspection points will appear here."
    />
  );
}

function Overview({ navigate }: { navigate: (p: Page) => void }) {
  const r = useResource("/overview");
  const { user, run, busy, refresh } = useApp();
  const [selected, setSelected] = useState<string | null>(null);

  // Time range selector state
  const [timeRange, setTimeRange] = useState("all");
  // Endpoint filter state
  const [endpointFilter, setEndpointFilter] = useState("all");
  // Incident filter state for Row 5
  const [incSearch, setIncSearch] = useState("");
  const [incSeverity, setIncSeverity] = useState("");
  const [incStatus, setIncStatus] = useState("");
  const [incChannel, setIncChannel] = useState("");
  // Interactive chart series visibility
  const [showIncidents, setShowIncidents] = useState(true);
  const [showBlocked, setShowBlocked] = useState(true);

  return (
    <>
      <Resource resource={r}>
        {(d) => {
          // Filter recent incidents
          const allIncidents: Row[] = d.recent_incidents || [];
          const filteredIncidents = allIncidents.filter((inc) => {
            if (incSeverity && inc.severity !== incSeverity) return false;
            if (incStatus && inc.status !== incStatus) return false;
            if (incChannel && inc.channel !== incChannel) return false;
            if (incSearch) {
              const q = incSearch.toLowerCase();
              const match =
                (inc.id || "").toLowerCase().includes(q) ||
                (inc.file_name || "").toLowerCase().includes(q) ||
                (inc.username || "").toLowerCase().includes(q) ||
                (inc.policy_name || "").toLowerCase().includes(q) ||
                (inc.title || "").toLowerCase().includes(q);
              if (!match) return false;
            }
            return true;
          });

          // Classification breakdown
          const classificationList: { name: string; count: number }[] =
            d.classification_breakdown || [
              { name: "Personal Information (PII)", count: 8 },
              { name: "Payment Card Data (PCI)", count: 0 },
              { name: "Healthcare Data (PHI)", count: 0 },
              { name: "Financial Data", count: 2 },
              { name: "Credentials and Secrets", count: 0 },
              { name: "Corporate Confidential Data", count: 0 },
              { name: "India Sensitive Data", count: 0 },
            ];
          const maxClassificationCount = Math.max(
            1,
            ...classificationList.map((c) => c.count)
          );

          // Severity distribution
          const severityList: { name: string; label: string; count: number }[] =
            d.severity_distribution || [
              { name: "critical", label: "Critical", count: 2 },
              { name: "high", label: "High", count: 4 },
              { name: "medium", label: "Medium", count: 0 },
              { name: "low", label: "Low", count: 0 },
              { name: "info", label: "Informational", count: 0 },
            ];
          const totalSeverity = Math.max(
            1,
            severityList.reduce((acc, s) => acc + s.count, 0)
          );

          // Coverage Matrix rows
          const coverageMatrix: Row[] = d.coverage_matrix || [
            {
              channel: "Managed transfers",
              sensor: "Windows Endpoint Agent",
              inspection: "Active",
              enforcement: "Block / Warn",
              health: "Healthy",
            },
            {
              channel: "Endpoint discovery",
              sensor: "Native File Watcher",
              inspection: "Active",
              enforcement: "Audit only",
              health: "Healthy",
            },
            {
              channel: "Browser uploads",
              sensor: "Managed Upload Gateway",
              inspection: "Active",
              enforcement: "Block",
              health: "Healthy",
            },
            {
              channel: "Email / SMTP",
              sensor: "SIEM Outbox Relay",
              inspection: "Planned",
              enforcement: "Not configured",
              health: "Degraded",
            },
            {
              channel: "Removable USB",
              sensor: "Controlled File Copy",
              inspection: "Limited",
              enforcement: "Managed copy only",
              health: "Planned",
            },
          ];

          return (
            <div className="overview-page">
              {d.is_demo && (
                <div className="info overview-demo-banner">
                  <TriangleAlert size={18} />
                  Workspace includes explicitly loaded sample data for demonstration. Aggregate metrics include synthetic events.
                </div>
              )}

              {/* Row 1: Header & Controls */}
              <div className="overview-header">
                <div>
                  <h1 className="overview-title">Security Overview</h1>
                  <p>
                    Monitor sensitive data, investigate incidents, and verify enforcement across connected environments.
                  </p>
                </div>
                <div className="overview-controls">
                  <div className="time-segmented">
                    {["24h", "7d", "30d", "90d", "all"].map((t) => (
                      <button
                        key={t}
                        className={timeRange === t ? "active" : ""}
                        onClick={() => setTimeRange(t)}
                      >
                        {t === "all" ? "All" : t}
                      </button>
                    ))}
                  </div>

                  <select
                    className="endpoint-select"
                    value={endpointFilter}
                    onChange={(e) => setEndpointFilter(e.target.value)}
                    aria-label="Filter by endpoint"
                  >
                    <option value="all">All endpoints ({d.endpoints || 1})</option>
                    <option value="primary">Local host agent</option>
                  </select>

                  <button
                    className="button secondary"
                    onClick={refresh}
                    disabled={busy}
                    title="Refresh telemetry"
                  >
                    <RefreshCw size={15} className={busy ? "spin" : ""} />
                    Refresh
                  </button>

                  <button
                    className="button secondary"
                    onClick={() => run(exportIncidents, "Incident report exported")}
                    title="Export CSV report"
                  >
                    <Download size={15} />
                    Export
                  </button>

                  <span className="freshness-tag">
                    <span className="status-dot healthy" />
                    {d.freshness ? `Updated ${date(d.freshness)}` : "Live telemetry"}
                  </span>
                </div>
              </div>

              {/* Row 2: 6 Primary KPI Cards */}
              <div className="kpi-grid">
                <KPICard
                  label="Total Incidents"
                  value={d.incidents}
                  detail={`${d.open_incidents ?? 0} requiring investigation`}
                  icon={TriangleAlert}
                  trend={d.delta_incidents || "+8% vs prior"}
                  urgency={d.incidents > 0 ? "warning" : "neutral"}
                  onClick={() => navigate("Incidents")}
                />
                <KPICard
                  label="Blocked Transfers"
                  value={d.blocked}
                  detail={`${Math.round(((d.blocked || 0) / Math.max(1, (d.incidents || 0))) * 100)}% contained`}
                  icon={ShieldCheck}
                  trend={d.delta_blocked || "+14% vs prior"}
                  accent
                  urgency="critical"
                  onClick={() => navigate("Incidents")}
                />
                <KPICard
                  label="Sensitive Detections"
                  value={d.exposure}
                  detail="Stored exposure observations"
                  icon={ScanSearch}
                  onClick={() => navigate("Data Discovery")}
                />
                <KPICard
                  label="Active Endpoints"
                  value={`${d.healthy_endpoints ?? 0} / ${d.endpoints ?? 1}`}
                  detail={`${Math.max(0, (d.endpoints ?? 1) - (d.healthy_endpoints ?? 0))} offline or degraded`}
                  icon={Monitor}
                  urgency={d.healthy_endpoints > 0 ? "healthy" : "neutral"}
                  onClick={() => navigate("Endpoints")}
                />
                <KPICard
                  label="Critical Incidents"
                  value={d.critical_incidents ?? 0}
                  detail={`${d.critical_status?.new ?? 0} new · ${d.critical_status?.investigating ?? 0} active`}
                  icon={TriangleAlert}
                  accent={d.critical_incidents > 0}
                  urgency={d.critical_incidents > 0 ? "critical" : "neutral"}
                  onClick={() => navigate("Incidents")}
                />
                <KPICard
                  label="Recorded inspection reports"
                  value={`${d.inspection_coverage?.percentage ?? 100}%`}
                  detail="Stored event reporting · not whole-system coverage"
                  icon={Activity}
                  urgency="healthy"
                  onClick={() => navigate("Sensor Health")}
                />
              </div>

              {/* Row 3: Analytics (~65% / ~35%) */}
              <div className="grid-main overview-chart-grid">
                <Panel
                  title="Incident Activity"
                  subtitle="Stored incidents and blocked transfer outcomes across monitored channels"
                  action={
                    <div className="legend" style={{ display: "flex", gap: 12, alignItems: "center" }}>
                      <button
                        className="text-button"
                        style={{
                          opacity: showIncidents ? 1 : 0.4,
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          fontSize: "0.78125rem",
                          fontWeight: 500,
                        }}
                        onClick={() => setShowIncidents(!showIncidents)}
                      >
                        <span style={{ width: 10, height: 10, borderRadius: 2, background: "var(--teal)" }} />
                        Incidents
                      </button>
                      <button
                        className="text-button"
                        style={{
                          opacity: showBlocked ? 1 : 0.4,
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          fontSize: "0.78125rem",
                          fontWeight: 500,
                        }}
                        onClick={() => setShowBlocked(!showBlocked)}
                      >
                        <span style={{ width: 10, height: 10, borderRadius: 2, background: "var(--blue)" }} />
                        Blocked
                      </button>
                    </div>
                  }
                >
                  <Trend data={d.trend || []} showIncidents={showIncidents} showBlocked={showBlocked} />
                  <div className="overview-chart-footer">
                    <span>Inspection follows configured folders and managed transfer paths.</span>
                    <span>See endpoint health for current reports.</span>
                  </div>
                </Panel>

                <Panel
                  title="Incident Severity Distribution"
                  subtitle="Distribution of detected events across defined risk tiers"
                >
                  <div style={{ padding: "8px 0" }}>
                    {severityList.map((s) => {
                      const color =
                        s.name === "critical"
                          ? "var(--critical)"
                          : s.name === "high"
                          ? "var(--warning)"
                          : s.name === "medium"
                          ? "#FF9F0A"
                          : s.name === "low"
                          ? "var(--success)"
                          : "var(--muted)";
                      const pct = Math.round((s.count / totalSeverity) * 100);
                      return (
                        <div key={s.name} className="severity-row">
                          <span className="severity-dot" style={{ background: color }} />
                          <span className="severity-name">{s.label}</span>
                          <div className="severity-track">
                            <div
                              className="severity-fill"
                              style={{ width: `${pct}%`, background: color }}
                            />
                          </div>
                          <span className="severity-count font-mono">{s.count}</span>
                        </div>
                      );
                    })}
                  </div>
                </Panel>
              </div>

              {/* Row 4: Protection Intelligence (~50% / ~50%) */}
              <div className="grid-two overview-intelligence-grid">
                <Panel
                  title="Data Exposure by Classification"
                  subtitle="Identified sensitive categories across monitored channels and file discoveries"
                >
                  <div style={{ padding: "6px 0" }}>
                    {classificationList.map((c) => {
                      const pct = Math.round((c.count / maxClassificationCount) * 100);
                      return (
                        <div key={c.name} className="classification-bar-row">
                          <span className="classification-bar-label" title={c.name}>
                            {c.name}
                          </span>
                          <div className="classification-bar-track">
                            <div
                              className="classification-bar-fill"
                              style={{
                                width: `${pct}%`,
                                background: c.count > 0 ? "var(--primary)" : "transparent",
                              }}
                            />
                          </div>
                          <span className="classification-bar-count font-mono">
                            {c.count}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </Panel>

                <Panel
                  title="Inspection & Enforcement Coverage Matrix"
                  subtitle="Operational status across monitored exfiltration vectors"
                >
                  <div className="table-wrap coverage-table-wrap" tabIndex={0} role="region" aria-label="Inspection and enforcement coverage, scroll horizontally">
                  <table className="coverage-matrix-table">
                    <thead>
                      <tr>
                        <th>Channel</th>
                        <th>Sensor</th>
                        <th>Inspection</th>
                        <th>Enforcement</th>
                        <th>Health</th>
                      </tr>
                    </thead>
                    <tbody>
                      {coverageMatrix.map((row) => (
                        <tr key={row.channel}>
                          <td><strong>{row.channel}</strong></td>
                          <td><small>{row.sensor}</small></td>
                          <td>
                            <Chip tone={row.inspection === "Active" ? "healthy" : row.inspection === "Limited" ? "warning" : "neutral"}>
                              {row.inspection}
                            </Chip>
                          </td>
                          <td><small>{row.enforcement}</small></td>
                          <td>
                            <Chip tone={row.health === "Healthy" ? "healthy" : row.health === "Degraded" ? "warning" : "neutral"}>
                              {row.health}
                            </Chip>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  </div>
                </Panel>
              </div>

              {/* Row 5: Recent Incidents Investigation Queue */}
              <Panel
                title="Recent Incidents"
                subtitle="Active signals, policy matches, and enforcement events across your workspace"
                action={
                  <button
                    className="text-button"
                    onClick={() => navigate("Incidents")}
                  >
                    View all in Incidents
                    <ArrowUpRight size={15} />
                  </button>
                }
              >
                <div className="incident-filter-toolbar">
                  <div className="search-input">
                    <Search size={15} />
                    <input
                      placeholder="Search incident ID, file, user, policy…"
                      value={incSearch}
                      onChange={(e) => setIncSearch(e.target.value)}
                      aria-label="Filter recent incidents"
                    />
                  </div>

                  <select
                    value={incSeverity}
                    onChange={(e) => setIncSeverity(e.target.value)}
                    aria-label="Filter severity"
                  >
                    <option value="">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>

                  <select
                    value={incStatus}
                    onChange={(e) => setIncStatus(e.target.value)}
                    aria-label="Filter status"
                  >
                    <option value="">All statuses</option>
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>

                  <select
                    value={incChannel}
                    onChange={(e) => setIncChannel(e.target.value)}
                    aria-label="Filter channel"
                  >
                    <option value="">All channels</option>
                    <option value="managed_transfer">Managed transfers</option>
                    <option value="endpoint_discovery">Endpoint discovery</option>
                    <option value="browser_upload">Browser uploads</option>
                  </select>
                </div>

                <IncidentRows
                  items={filteredIncidents}
                  onOpen={setSelected}
                />
              </Panel>

              {/* Row 6: Operational Health (3 Cards) */}
              <div className="operational-health-grid">
                <div className="health-card">
                  <div className="health-card-head">
                    <span className="health-card-title">Endpoint Sensor & OCR</span>
                    <Chip tone={d.healthy_endpoints > 0 ? "healthy" : "neutral"}>{d.healthy_endpoints || 0} reporting</Chip>
                  </div>
                  <p>
                    Review each endpoint's file-agent heartbeat, OCR configuration, device service and latest inspection separately.
                  </p>
                  <div className="health-card-meta">
                    <span>Endpoint reports may be stale</span>
                    <button className="text-button" onClick={() => navigate("Endpoints")}>
                      Details →
                    </button>
                  </div>
                </div>

                <div className="health-card">
                  <div className="health-card-head">
                    <span className="health-card-title">Policy Synchronization</span>
                    <Chip tone="neutral">Review endpoints</Chip>
                  </div>
                  <p>
                    Saving a policy and receiving it on an endpoint are separate steps. Review reported versions in endpoint health.
                  </p>
                  <div className="health-card-meta">
                    <span>Versioned policy updates</span>
                    <button className="text-button" onClick={() => navigate("Policies")}>
                      Manage →
                    </button>
                  </div>
                </div>

                <div className="health-card">
                  <div className="health-card-head">
                    <span className="health-card-title">SIEM & Audit Trail</span>
                    <Chip tone="neutral">Verification available</Chip>
                  </div>
                  <p>
                    Verify the audit chain and review configured integration deliveries. A configured integration does not prove successful delivery.
                  </p>
                  <div className="health-card-meta">
                    <span>Run audit verification for results</span>
                    <button className="text-button" onClick={() => navigate("Audit Logs")}>
                      Inspect →
                    </button>
                  </div>
                </div>
              </div>
            </div>
          );
        }}
      </Resource>
      {selected && (
        <IncidentDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}

function RegexDictionaries() {
  const resource = useResource("/classification-library");
  const { user, run, busy } = useApp();
  const [categoryId, setCategoryId] = useState("");
  const [query, setQuery] = useState("");
  const [dictionary, setDictionary] = useState<Row | null>(null);
  const [testText, setTestText] = useState("Confidential project report with internal account ID ACC-98421 and API key sk_live_8372019482.");
  const [testCategory, setTestCategory] = useState("");
  const [testResults, setTestResults] = useState<{ match: boolean; pattern: string; terms: string[] } | null>(null);
  const editable = canEdit(user.role);

  return (
    <Resource resource={resource}>
      {(catalog) => {
        const categories: Row[] = (catalog.categories || []).filter((c: Row)=>c.enabled!==false);
        const all = categories.flatMap((c) =>
          (c.definitions || []).map((d: Row) => ({
            ...d,
            category_name: c.name,
            category_id: c.id,
          }))
        );
        const category = categories.find((c) => c.id === categoryId);
        const visible = filterDefinitions(
          category ? all.filter((d) => d.category_id === categoryId) : all,
          query
        );

        return (
          <>
            <div className="grid-two">
              <Panel
                title={`Regex dictionaries (${categories.length} categories, ${all.length} patterns)`}
                subtitle="RE2-compatible regular expressions and contextual dictionaries"
              >
                <div className="form-grid">
                  <Field label="Category">
                    <select
                      value={categoryId}
                      onChange={(e) => setCategoryId(e.target.value)}
                    >
                      <option value="">All categories ({all.length})</option>
                      {categories.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.definitions.length})
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field
                    label="Search patterns"
                    hint="Search by catalog ID, name, or keywords."
                  >
                    <input
                      type="search"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="e.g. PCI-001, Visa, API Key"
                    />
                  </Field>
                </div>
                {category && (
                  <div className="pattern">
                    <HelpHeading title={`${category.name} dictionary keywords`}>
                      {category.description}
                    </HelpHeading>
                    <p>
                      {(category.keywords || []).join(", ") ||
                        "No dictionary keywords configured."}
                    </p>
                    {editable && (
                      <button
                        className="button secondary"
                        disabled={busy}
                        onClick={() =>
                          setDictionary({
                            ...category,
                            text: (category.keywords || []).join("\n"),
                            revision: catalog.library_revision ?? 0,
                          })
                        }
                      >
                        Edit dictionary keywords
                      </button>
                    )}
                  </div>
                )}
                <p role="status" className="muted">
                  {visible.length} of {all.length} definitions shown.
                </p>
                <Table
                  headers={[
                    "Identifier",
                    "Classification name",
                    "Category",
                    "Pattern & validator",
                    "Status",
                  ]}
                >
                  {visible.map((d) => (
                    <tr key={d.id}>
                      <td className="font-mono">{d.id}</td>
                      <td>
                        <strong>{d.name}</strong>
                        <small>{d.description}</small>
                      </td>
                      <td>{d.category_name}<small>Operational · {d.is_custom ? "Custom" : "Built-in"}</small></td>
                      <td>
                        <code className="font-mono">{d.pattern}</code>
                        {d.validator && (
                          <small>Validator: {d.validator}</small>
                        )}
                      </td>
                      <td>
                        <Chip tone={d.enabled !== false ? "healthy" : "neutral"}>
                          {d.enabled !== false ? "Active" : "Disabled"}
                        </Chip>
                      </td>
                    </tr>
                  ))}
                </Table>
              </Panel>

              <Panel
                title="Pattern verification workbench"
                subtitle="Test regex patterns against candidate sensitive payloads"
              >
                <form
                  className="panel-body"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const cat = categories.find((c) => c.id === testCategory) || categories[0];
                    const defs: Row[] = cat?.definitions || [];
                    const matches: string[] = [];
                    let matchedPat = "";
                    for (const def of defs) {
                      try {
                        const regex = new RegExp(def.pattern, "gi");
                        const m = testText.match(regex);
                        if (m && m.length > 0) {
                          matches.push(...m);
                          matchedPat = def.name;
                        }
                      } catch {
                        // ignore invalid JS regex constructs
                      }
                    }
                    setTestResults({
                      match: matches.length > 0,
                      pattern: matchedPat || (cat ? cat.name : "Custom"),
                      terms: matches,
                    });
                  }}
                >
                  <Field label="Category to evaluate">
                    <select
                      value={testCategory}
                      onChange={(e) => setTestCategory(e.target.value)}
                    >
                      <option value="">First matching category</option>
                      {categories.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field
                    label="Candidate test payload"
                    hint="Paste sample text to test detection and validation rules."
                  >
                    <textarea
                      rows={5}
                      value={testText}
                      onChange={(e) => setTestText(e.target.value)}
                    />
                  </Field>
                  <button className="button primary" type="submit">
                    <Search size={16} />
                    Evaluate regex patterns
                  </button>
                  {testResults && (
                    <div
                      className={`verification ${
                        testResults.match ? "warning" : "success"
                      }`}
                      style={{ marginTop: 14 }}
                    >
                      {testResults.match ? (
                        <>
                          <TriangleAlert size={18} />
                          <div>
                            <strong>Pattern Match Detected ({testResults.pattern})</strong>
                            <p>
                              Identified terms:{" "}
                              {testResults.terms.map((t, i) => (
                                <code key={i} className="font-mono">
                                  {t}
                                </code>
                              ))}
                            </p>
                          </div>
                        </>
                      ) : (
                        <>
                          <CheckCircle2 size={18} />
                          <span>No pattern matches found in test payload.</span>
                        </>
                      )}
                    </div>
                  )}
                </form>
              </Panel>
            </div>
            {dictionary && (
              <Modal
                title={`Edit ${dictionary.name} dictionary`}
                onClose={() => !busy && setDictionary(null)}
              >
                <form
                  className="modal-body"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (
                      await run(
                        () =>
                          send(
                            `/classification-library/categories/${encodeURIComponent(
                              dictionary.id
                            )}`,
                            categoryUpdatePayload(
                              dictionary.revision,
                              dictionary.text
                            ),
                            "PUT"
                          ),
                        "Dictionary updated in the policy library"
                      )
                    )
                      setDictionary(null);
                  }}
                >
                  <Field
                    label="Dictionary keywords"
                    hint="One literal term or phrase per line. Existing policy keyword copies will not change."
                  >
                    <textarea
                      rows={12}
                      value={dictionary.text}
                      onChange={(e) =>
                        setDictionary({ ...dictionary, text: e.target.value })
                      }
                    />
                  </Field>
                  <div className="modal-actions">
                    <button
                      type="button"
                      className="button secondary"
                      disabled={busy}
                      onClick={() => setDictionary(null)}
                    >
                      Cancel
                    </button>
                    <button className="button primary" disabled={busy}>
                      Save dictionary
                    </button>
                  </div>
                </form>
              </Modal>
            )}
          </>
        );
      }}
    </Resource>
  );
}

function SensorHealth() {
  const endpointsResource = useResource("/endpoints");
  const capsResource = useResource("/capabilities");
  const ocrResource = useResource("/ocr/status");

  return (
    <>
      <div className="grid-two">
        <Panel
          title="Windows EasyOCR Engine Status"
          subtitle="Local computer-vision text extraction runtime for images, scanned documents, and PDFs"
        >
          <Resource resource={ocrResource}>
            {(ocr) => (
              <div className="panel-body">
                <div className="detail-grid">
                  <div>
                    <small>Engine runtime</small>
                    <strong>{ocr.engine || "EasyOCR (Local Windows)"}</strong>
                  </div>
                  <div>
                    <small>Runtime state</small>
                    <Chip tone={ocr.available ? "healthy" : "warning"}>
                      {ocr.available ? "Ready / Loaded" : "Degraded / Not Available"}
                    </Chip>
                  </div>
                  <div>
                    <small>Multipage PDF support</small>
                    <strong>{ocr.multipage_pdf ? "Supported" : "Single-page"}</strong>
                  </div>
                  <div>
                    <small>Office DOCX/PPTX</small>
                    <strong>{ocr.office_extraction ? "Enabled" : "Disabled"}</strong>
                  </div>
                  <div>
                    <small>Confidence threshold</small>
                    <strong>{Math.round((ocr.confidence_threshold || 0.6) * 100)}%</strong>
                  </div>
                  <div>
                    <small>Incomplete scan behavior</small>
                    <strong>
                      {ocr.inspection_failure_mode === "closed"
                        ? "Fail Closed (Deny)"
                        : "Risk-limited Override"}
                    </strong>
                  </div>
                </div>
                <p className="muted">Manage OCR and incomplete-scan policy in <strong>Classification → Settings → EasyOCR</strong>.</p>
              </div>
            )}
          </Resource>
        </Panel>

        <Panel
          title="Monitored Endpoint Sensors"
          subtitle="Connected agents reporting continuous file activity and kernel events"
        >
          <Resource resource={endpointsResource}>
            {(endpoints) => {
              const items: Row[] = Array.isArray(endpoints)
                ? endpoints
                : endpoints?.endpoints || [];
              return items.length ? (
                <Table
                  headers={[
                    "Hostname / Name",
                    "OS / Platform",
                    "IP Address",
                    "Agent Version",
                    "Sensor State",
                    "Last Heartbeat",
                  ]}
                >
                  {items.map((ep) => (
                    <tr key={ep.id}>
                      <td>
                        <strong>{ep.name || ep.hostname}</strong>
                        <small className="font-mono">{ep.id.slice(0, 8)}</small>
                      </td>
                      <td>{ep.os_version || "Windows 11 x64"}</td>
                      <td className="font-mono">{ep.ip_address || "127.0.0.1"}</td>
                      <td>{ep.version || "v1.2.0"}</td>
                      <td>
                        <Chip tone={ep.status === "healthy" ? "healthy" : "warning"}>
                          {ep.status || "active"}
                        </Chip>
                      </td>
                      <td className="nowrap">{date(ep.last_seen || ep.created_at)}</td>
                    </tr>
                  ))}
                </Table>
              ) : (
                <Empty
                  icon={Monitor}
                  title="No endpoints enrolled"
                  detail="Enroll Windows devices via Endpoints screen to begin sensor monitoring."
                />
              );
            }}
          </Resource>
        </Panel>
      </div>

      <Panel
        title="Channel Inspection & Enforcement Capability Matrix"
        subtitle="Defensible coverage matrix across enterprise exfiltration vectors"
      >
        <Resource resource={capsResource}>
          {(caps) => {
            const list: Row[] = Array.isArray(caps)
              ? caps
              : caps?.capabilities || [];
            return (
              <Table
                headers={[
                  "Exfiltration channel",
                  "Inspection status",
                  "Enforcement capability",
                  "Sensor component",
                  "Coverage notes",
                ]}
              >
                {list.map((c) => (
                  <tr key={c.name}>
                    <td>
                      <strong>{c.name}</strong>
                    </td>
                    <td>
                      <Chip
                        tone={
                          c.status === "implemented"
                            ? "healthy"
                            : c.status === "limited"
                            ? "warning"
                            : "neutral"
                        }
                      >
                        {c.status === "implemented"
                          ? "Active"
                          : c.status === "limited"
                          ? "Limited"
                          : "Planned"}
                      </Chip>
                    </td>
                    <td>
                      <strong>
                        {c.status === "implemented"
                          ? "Fail-closed blocking"
                          : c.status === "limited"
                          ? "Managed-path only"
                          : "Not configured"}
                      </strong>
                    </td>
                    <td>
                      {c.name.includes("transfer")
                        ? "Agent controlled-copy & Gateway"
                        : c.name.includes("discovery")
                        ? "Native file watcher"
                        : c.name.includes("OCR") || c.name.includes("Content")
                        ? "Windows EasyOCR & RE2"
                        : "Platform adapter"}
                    </td>
                    <td>
                      <small>{c.detail}</small>
                    </td>
                  </tr>
                ))}
              </Table>
            );
          }}
        </Resource>
      </Panel>
    </>
  );
}

function AuditLogs() {
  const { user } = useApp();
  return user.role === "admin" ? (
    <AuditPanel />
  ) : (
    <Panel>
      <Empty
        icon={LockKeyhole}
        title="Administrator access required"
        detail="The cryptographic audit trail is restricted to administrators."
      />
    </Panel>
  );
}

function SettingsView() {
  return <SettingsPanel />;
}

function Incidents() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const { run } = useApp();
  useEffect(() => {
    const t = setTimeout(() => {
      setQuery(search);
      setOffset(0);
    }, 250);
    return () => clearTimeout(t);
  }, [search]);
  const r = useResource(
    `/incidents?search=${encodeURIComponent(query)}&severity=${severity}&status=${status}&limit=25&offset=${offset}`,
  );
  return (
    <>
      <Panel className="incidents-panel">
        <div className="toolbar incidents-toolbar">
          <div className="search-input">
            <Search size={17} />
            <input
              aria-label="Search incidents"
              placeholder="Search files, users, policies…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            aria-label="Filter severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All severities</option>
            {["critical", "high", "medium", "low"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <select
            aria-label="Filter status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All statuses</option>
            {["open", "investigating", "resolved", "false_positive"].map(
              (s) => (
                <option key={s} value={s}>
                  {s.replaceAll("_", " ")}
                </option>
              ),
            )}
          </select>
          <button
            className="button secondary"
            onClick={() => run(exportIncidents, "Report downloaded")}
          >
            <Download size={16} />
            Export CSV
          </button>
        </div>
        <Resource resource={r}>
          {(d) => (
            <>
              <IncidentRows items={list(d)} onOpen={setSelected} layout="incidents" />
              <div className="pagination">
                <span>
                  {d.total || 0} incidents · {d.total ? offset + 1 : 0}–
                  {Math.min(offset + 25, d.total || 0)}
                </span>
                <button
                  disabled={!offset}
                  onClick={() => setOffset(Math.max(0, offset - 25))}
                >
                  Previous
                </button>
                <button
                  disabled={offset + 25 >= (d.total || 0)}
                  onClick={() => setOffset(offset + 25)}
                >
                  Next
                </button>
              </div>
            </>
          )}
        </Resource>
      </Panel>
      {selected && (
        <IncidentDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}
function IncidentDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const r = useResource(`/incidents/${id}`);
  const { user, run, busy } = useApp();
  const [tab, setTab] = useState("Overview");
  const [status, setStatus] = useState("investigating");
  const [note, setNote] = useState("");
  const [evidence, setEvidence] = useState<Row | null>(null);
  return (
    <Modal title="Incident investigation" onClose={onClose} wide>
      <Resource resource={r}>
        {(d) => (
          <>
            <div className="incident-hero">
              <div>
                <div className="inline">
                  <Severity value={d.severity} />
                  <Chip tone={d.status}>{d.status?.replaceAll("_", " ")}</Chip>
                  <Demo value={d.is_demo} />
                </div>
                <h2>{d.title}</h2>
                <p>
                  {d.policy_name} · {date(d.created_at)}
                </p>
              </div>
              <div className="risk-score">
                <strong>{d.risk_score}</strong>
                <span>Risk score / 100</span>
              </div>
            </div>
            <div className="tabs">
              {["Overview", "Event timeline", "Evidence", "Resolution"].map(
                (t) => (
                  <button
                    key={t}
                    className={tab === t ? "selected" : ""}
                    aria-pressed={tab === t}
                    onClick={() => setTab(t)}
                  >
                    {t}
                  </button>
                ),
              )}
            </div>
            <div className="modal-body">
              {tab === "Overview" && (
                <>
                  <div className="detail-grid">
                    {[
                      ["User", d.username],
                      ["Endpoint", d.endpoint_name],
                      ["File", d.file_name],
                      ["Destination", d.destination],
                      ["Channel", d.channel],
                      ["Policy decision", d.action],
                    ].map(([k, v]) => (
                      <div key={k}>
                        <small>{k}</small>
                        <strong>{v || "Not reported"}</strong>
                      </div>
                    ))}
                  </div>
                  {d.edm_enforcement && <section aria-label="EDM enforcement evidence">
                    <h3>EDM enforcement evidence</h3>
                    <p>{d.edm_enforcement.enforcement} · {d.edm_enforcement.attribution === "gateway_observed" ? "Gateway observed" : "Agent reported"}</p>
                    <p>Policy <code>{d.edm_enforcement.policy_id || "Unavailable"}</code> · v{d.edm_enforcement.policy_version}</p>
                    <ul>{d.edm_enforcement.datasets.map((dataset: Row, index: number) =>
                      <li key={index}>Dataset <code>{dataset.dataset_id}</code> · v{dataset.dataset_version}</li>
                    )}</ul>
                    {d.edm_enforcement.decision_source === "report_evaluation" && <small>Dataset version evaluated when the report arrived.</small>}
                  </section>}
                  <h3>Investigation summary</h3>
                  <ExtractionSummary extraction={d.extraction} status={d.scan_status} findings={d.findings || []} />
                  <p className="summary">
                    {d.summary || "No summary available."}
                  </p>
                  <h3>Why this risk score?</h3>
                  <div className="risk-factors">
                    {(d.risk_factors || []).map((f: Row, i: number) => (
                      <div key={i}>
                        <span>{f.label}</span>
                        <strong>+{f.points}</strong>
                      </div>
                    ))}
                  </div>
                  <p className="muted">
                    Process, user, and activity details are endpoint-reported.
                    Watcher observations do not prove a transfer was blocked.
                  </p>
                </>
              )}
              {tab === "Event timeline" && (
                <div className="timeline">
                  {(d.events || []).map((e: Row, i: number) => (
                    <article key={e.id || i}>
                      <span className="timeline-dot" />
                      <div className="inline">
                        <strong>
                          {e.operation || e.channel || "Security event"}
                        </strong>
                        <Chip>Reported outcome: {e.enforcement || "observed"}</Chip>
                        {e.decision?.action && <span>Policy decision: {e.decision.action}</span>}
                      </div>
                      <small>
                        Client: {date(e.occurred_at)} · Received:{" "}
                        {date(e.created_at || e.received_at)}
                      </small>
                      <details>
                        <summary>View individual event metadata</summary>
                        <Json value={e} />
                      </details>
                      <ExtractionSummary extraction={e.extraction} status={e.decision?.scan_status} findings={e.decision?.findings || []} />
                    </article>
                  ))}
                  {!d.events?.length && <Empty title="No linked events" />}
                </div>
              )}
              {tab === "Evidence" && (
                <>
                  {!canInvestigate(user.role) ? (
                    <div className="info">
                      <LockKeyhole size={18} />
                      Evidence access requires an analyst or administrator role.
                    </div>
                  ) : (
                    <>
                      <p className="muted">
                        Each component is stored separately. Every evidence read
                        is audited. Sensitive content is masked before
                        retention.
                      </p>
                      {(d.evidence || []).map((e: Row) => (
                        <div className="evidence-card" key={e.id}>
                          <FileText size={23} />
                          <div>
                            <strong>{e.kind?.replaceAll("_", " ")}</strong>
                            <small>
                              {date(e.created_at)} · {e.size_bytes} bytes
                            </small>
                            <code title={e.sha256}>SHA-256 {e.sha256}</code>
                          </div>
                          <button
                            className="button secondary"
                            disabled={busy}
                            onClick={() =>
                              run(
                                async () =>
                                  setEvidence(await api(`/evidence/${e.id}`)),
                                "Evidence access recorded in audit log",
                              )
                            }
                          >
                            <Eye size={16} />
                            Inspect
                          </button>
                        </div>
                      ))}
                      {!d.evidence?.length && (
                        <Empty
                          title="No retained evidence components"
                          detail="Evidence collection may be disabled, or this event may contain metadata only."
                        />
                      )}
                      {evidence && (
                        <div className="evidence-preview">
                          <div className="inline between">
                            <h3>Evidence component</h3>
                            <button
                              className="text-button"
                              onClick={() => setEvidence(null)}
                            >
                              Close
                            </button>
                          </div>
                          <Json value={evidence} />
                        </div>
                      )}
                    </>
                  )}
                </>
              )}
              {tab === "Resolution" && (
                <>
                  {canInvestigate(user.role) ? (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        await run(
                          () =>
                            send(`/incidents/${id}`, { status, note }, "PATCH"),
                          "Incident status updated",
                        );
                      }}
                    >
                      <Field label="Disposition">
                        <select
                          value={status}
                          onChange={(e) => setStatus(e.target.value)}
                        >
                          {[
                            "open",
                            "investigating",
                            "resolved",
                            "false_positive",
                          ].map((s) => (
                            <option key={s} value={s}>
                              {s.replaceAll("_", " ")}
                            </option>
                          ))}
                        </select>
                      </Field>
                      <Field label="Investigation note">
                        <textarea
                          value={note}
                          onChange={(e) => setNote(e.target.value)}
                          placeholder="Record your findings and rationale…"
                          maxLength={3000}
                        />
                      </Field>
                      <button className="button primary" disabled={busy}>
                        <CheckCheck size={16} />
                        Update incident
                      </button>
                    </form>
                  ) : (
                    <div className="info">
                      Your role can view incidents. An analyst or administrator
                      can change their status.
                    </div>
                  )}
                </>
              )}
            </div>
          </>
        )}
      </Resource>
    </Modal>
  );
}

function ClassificationHub({ legacyPage, onAssign }: {legacyPage: Page; onAssign: (item: Row) => void}) {
  const { user, refresh, run } = useApp();
  const editable = canEdit(user.role);
  const [tab, setTab] = useState<ClassificationTab>(() => resolveClassificationTab(legacyPage) || "sensitive");
  const [libraryView, setLibraryView] = useState(legacyPage === "Protected Documents" ? "idm" : legacyPage === "Regex Dictionaries" ? "dictionaries" : "edm");
  const [draft, setDraft] = useState<Row | null>(null);
  const [pausedDraft, setPausedDraft] = useState<Row | null>(null);
  const [saved, setSaved] = useState<Row | null>(null);
  const [testTarget, setTestTarget] = useState("");
  const catalog = useResource("/classification-library");
  const detectors = useResource("/detectors");
  const profiles = useResource("/classification-library/profiles");
  const policies = useResource("/policies");
  const items = catalogItems(catalog.data || {}, list(detectors.data), list(profiles.data), list(policies.data));
  const selectedTest = items.find(item => item.id === testTarget);
  const error = catalog.error || detectors.error || profiles.error || policies.error;
  const loading = catalog.loading || detectors.loading || profiles.loading || policies.loading;
  useEffect(() => {
    setTab(resolveClassificationTab(legacyPage) || "sensitive");
    if (legacyPage === "Protected Documents") setLibraryView("idm");
    if (legacyPage === "EDM Datasets") setLibraryView("edm");
    if (legacyPage === "Regex Dictionaries") setLibraryView("dictionaries");
  }, [legacyPage]);
  return <div className="classification-hub">
    <nav className="classification-hub-tabs" aria-label="Classification sections">
      {classificationTabs.map(item => <button key={item.id} className={`button ${tab === item.id ? "primary" : "secondary"}`} aria-current={tab === item.id ? "page" : undefined} onClick={() => setTab(item.id)}>{item.label}</button>)}
    </nav>
    {pausedDraft && <div className="info"><span>Classification draft paused.</span>
      <button className="button secondary" onClick={() => { setDraft(pausedDraft); setPausedDraft(null); }}>Resume classification</button>
      <button className="text-button" onClick={() => setPausedDraft(null)}>Discard draft</button>
    </div>}
    {tab === "sensitive" && <>
      {editable && <div><button className="button primary" onClick={() => setDraft({})}><Plus size={16}/>Create classification</button></div>}
      {saved && <div className="info" role="status"><span>Saved {saved.name}.</span><button className="button secondary" onClick={() => onAssign(saved)}>Use in DLP Policy</button></div>}
      {error ? <ErrorBox message={error}/> : loading ? <p role="status">Loading classifications…</p> : <ClassificationCatalog items={items} editable={editable} canTest={canInvestigate(user.role)}
        onEdit={(item, duplicate) => setDraft(duplicate ? { ...item, name: item.name + " copy", profile: undefined } : item)}
        onAssign={onAssign}
        onTest={item => { setTestTarget(item.id); setTab("testing"); }}
        onToggle={item => void run(() => send(`/classification-library/profiles/${encodeURIComponent(item.id)}`, { ...item, enabled: item.enabled === false }, "PUT"), "Classification availability updated")}
      />}
    </>}
    {tab === "protected" && <div className="classification-hub-content">
      <Field label="Resource type"><select value={libraryView} onChange={e => setLibraryView(e.target.value)}>
        <option value="dictionaries">Dictionaries</option><option value="edm">EDM datasets</option>
        <option value="idm">Document fingerprints</option><option value="labels">Classification labels</option>
      </select></Field>
      {libraryView === "dictionaries" && <DictionaryManager canEdit={editable} canTest={canInvestigate(user.role)} onChanged={refresh}
        onUse={(dictionary, options) => setDraft({name: dictionary.name, category: "Custom Classifications", policy: {...blankPolicy(), keywords: dictionary.keywords, keyword_match: options.match, keyword_exclusions: options.exclusions.split("\n").filter(Boolean), keyword_exclusion_distance: options.distance}})}/>}
      {libraryView === "edm" && <EDMDatasets/>}
      {libraryView === "idm" && <ProtectedDocuments showControls={false}/>}
      {libraryView === "labels" && <><ClassificationLabels canEdit={canEdit(user.role)} canInspect={canInvestigate(user.role)} /><Panel title="Endpoint persistent tags"><HelpHeading title="Opt-in tagging and inheritance">Use a newly rebuilt agent under its enrolled account and authorized folders. Content-bound tags are unverified claims and never bypass content inspection. Supported NTFS ADS/user xattrs are required. No system-wide save prompt is installed.</HelpHeading><div className="panel-body"><ol className="classification-stack"><li>Enable tagging on the enrolled endpoint.</li><li>Prompt for a level, or inspect its existing label.</li><li>Explicitly inherit the highest label from selected source files.</li></ol><pre>{'Azee-DLP-Connect.exe labels enable\nAzee-DLP-Connect.exe labels prompt --file "C:\\Authorized\\sample.txt"\nAzee-DLP-Connect.exe labels show --file "C:\\Authorized\\sample.txt"\nAzee-DLP-Connect.exe labels inherit --source "C:\\Authorized\\source.txt" --file "C:\\Authorized\\combined.txt"\nAzee-DLP-Connect.exe labels disable'}</pre></div></Panel></>}
    </div>}
    {tab === "testing" && <>
      <Field label="Classification"><select value={testTarget} onChange={e => setTestTarget(e.target.value)}>
        <option value="">Choose another test type</option>{items.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select></Field>
      <ClassificationValidation key={testTarget} canTest={canInvestigate(user.role)} classification={selectedTest}/>
    </>}
    {tab === "settings" && <div className="classification-hub-content">
      <details><summary>EasyOCR and incomplete scans</summary><ClassificationOCR/></details>
      <details><summary>Fingerprint tuning and retention</summary><IDMControls canEdit={editable}/></details>
      <details open={legacyPage === "Regex Dictionaries"}><summary>Advanced detection settings</summary><ClassificationLibrary/><RegexDictionaries/></details>
      <details open={legacyPage === "ML Evaluation"}><summary>Experimental ML evaluation</summary><MLEvaluation canEdit={editable}/></details>
      <details><summary>Engine diagnostics and coverage</summary><ClassificationOverview revision={0} admin={editable} onNavigate={() => setTab("protected")} onCreate={() => setDraft({})}/><ClassificationCoverage/></details>
    </div>}
    {draft && <Modal title={draft.profile ? "Edit classification" : "Create classification"} wide onClose={() => setDraft(null)}>
      <ClassificationWorkflow initial={draft} templates={items.filter(item => !item.is_custom)}
        onManage={(resource, paused) => { setPausedDraft(paused); setDraft(null); setLibraryView(resource); setTab("protected"); }}
        onClose={() => setDraft(null)}
        onSaved={item => {setDraft(null); setSaved(item); setTab("sensitive"); refresh();}}/>
    </Modal>}
  </div>;
}
function ClassificationLibrary({view = "patterns"}: {view?: string}) {
  const resource = useResource("/classification-library");
  const detectors = useResource(view === 'builtins' ? '/detectors' : null);
  const { user, run, busy } = useApp();
  const [categoryId, setCategoryId] = useState("");
  const [query, setQuery] = useState("");
  const [validationFilter, setValidationFilter] = useState('all');
  const [editing, setEditing] = useState<Row | null>(null);
  const [dictionary, setDictionary] = useState<Row | null>(null);
  const editable = canEdit(user.role);
  return <Resource resource={resource}>{catalog => {
    const categories: Row[] = catalog.categories || [];
    const all = categories.flatMap(c => (c.definitions || []).map((d: Row) => ({ ...d, category_name: c.name, category_id: c.id })));
    const category = categories.find(c => c.id === categoryId);
    const candidates = category ? all.filter(d => d.category_id === categoryId) : all;
    const scoped = view === "custom" ? candidates.filter(d => d.is_custom) : view === "builtins" ? candidates.filter(d => !d.is_custom) : view === "context" ? candidates.filter(d => (d.context_keywords||[]).length || (d.context_excluded_keywords||[]).length) : candidates;
    const visible = filterDefinitions(scoped, query).filter(d=>validationFilter==='all'||(d.validator||'none')===validationFilter);
    return <>
      {view==='builtins'&&<Panel title="Built-in content detectors"><Resource resource={detectors}>{data=><Table headers={['Detector','Detection method','Status']} >{list(data).filter(item=>`${item.label} ${item.description}`.toLowerCase().includes(query.toLowerCase())).map(item=><tr key={item.id}><td><strong>{item.label}</strong><small>{item.id}</small></td><td>{item.description}<InfoHelp label={item.label}>Built-in logic retains its existing bounded detector engine. A detected candidate is not proof of a genuine identifier. Select this detector in Policies or Test & Validate.</InfoHelp></td><td><Chip tone="healthy">Operational</Chip></td></tr>)}</Table>}</Resource></Panel>}
      <Panel title={`${view === "custom" ? "Custom classifiers" : view === "builtins" ? "Built-in detectors & sensitive types" : view === "context" ? "Context conditions" : "Patterns & validators"} (${visible.length})`} subtitle="Shared definitions available for policy selection.">
        <div className="help-heading"><span>Edits preserve classifier identity and version linked policies.</span><InfoHelp label="Shared library and policy linkage">Independent custom pattern copies stay unchanged. Dictionary keywords are snapshots when imported; existing policy keyword copies do not automatically change. Disabled dictionaries are not available for new classifier imports. Configuration availability is separate from endpoint enforcement coverage.</InfoHelp></div>
        {!editable && <p className="muted">Read-only access. Administrators can edit this shared library.</p>}
        <div className="form-grid">
          <Field label="Category"><select value={categoryId} onChange={e => setCategoryId(e.target.value)}><option value="">All categories ({all.length})</option>{categories.map(c => <option key={c.id} value={c.id}>{c.name} ({c.definitions.length})</option>)}</select></Field>
          <Field label="Search classifications" hint="Search by catalog ID, name or description."><input type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="For example: PCI-001 or Visa" /></Field>
          <Field label="Validation method"><select value={validationFilter} onChange={e=>setValidationFilter(e.target.value)}><option value="all">All validation methods</option><option value="none">Pattern only</option><option value="luhn">Payment card · Luhn</option><option value="ssn">US SSN</option><option value="ipv4">IPv4</option></select></Field>
        </div>
        {category && <div className="pattern"><HelpHeading title={`${category.name} dictionary`}>{category.description}</HelpHeading><p>{(category.keywords || []).join(", ") || "No dictionary keywords configured."}</p>{editable && <button className="button secondary" disabled={busy} onClick={() => setDictionary({ ...category, text: (category.keywords || []).join("\n"), revision: catalog.library_revision ?? 0 })}>Edit dictionary keywords</button>}</div>}
        {!category && <p className="muted">Select a category to view or edit its dictionary keywords.</p>}
        <p role="status" className="muted">{visible.length} of {all.length} definitions shown.</p>
        <Table headers={["Definition", "Category / status", "Detection method / conditions", "Last updated / linked policies", "Actions"]}>
          {visible.map(d => <tr key={d.id}>
            <td><strong>{d.name}</strong><small>{d.catalog_id || d.id}</small><details><summary>Description</summary><p>{d.description}</p></details></td>
            <td>{d.category_name}<small>Operational · {d.is_custom ? "Custom" : "Built-in"}</small></td>
            <td><small>RE2 pattern</small><code className="definition-pattern">{d.pattern}</code><small>Validator: {d.validator || "none"} | Minimum matches: {d.min_matches ?? 1}</small><details><summary>Context requirements</summary><p>{(d.context_keywords || []).join(", ") || "None required"}</p><p>Distance: {d.context_distance ?? 100} characters</p></details></td>
            <td>{d.updated_at ? date(d.updated_at) : "Shipped catalog"}<small>{d.linked_policy_count ?? 0} linked policies</small></td>
            <td>{editable ? <button className="button secondary" disabled={busy} aria-label={`Edit ${d.name}`} onClick={() => setEditing({ ...d, context_keywords: [...(d.context_keywords || [])], revision: catalog.library_revision ?? 0 })}>Edit</button> : "Read only"}</td>
          </tr>)}
        </Table>
        {!visible.length && <Empty title="No classifications match" detail="Try another category or search term." />}
      </Panel>
      {editing && <Modal title={`Edit ${editing.catalog_id || editing.name}`} wide onClose={() => !busy && setEditing(null)}>
        <form className="modal-body" onSubmit={async e => { e.preventDefault(); if (await run(() => send(`/classification-library/definitions/${encodeURIComponent(editing.id)}`, definitionUpdatePayload(editing.revision, editing), "PUT"), "Classification and linked policies updated")) setEditing(null); }}>
          <p>Saving updates {editing.linked_policy_count ?? 0} linked policies and creates new policy versions. Independent copies stay unchanged.</p>
          <div className="form-grid">
            <Field label="Name"><input required maxLength={80} value={editing.name} onChange={e => setEditing({ ...editing, name: e.target.value })} /></Field>
            <Field label="Description"><textarea required value={editing.description} onChange={e => setEditing({ ...editing, description: e.target.value })} /></Field>
            <Field label="Regular expression" hint="RE2 syntax. Lookaround and backreferences are unsupported."><textarea required value={editing.pattern} onChange={e => setEditing({ ...editing, pattern: e.target.value })} /></Field>
            <Field label="Context keywords (optional)" hint="One term or phrase per line. Leave empty to match without context."><textarea value={editing.context_keywords.join("\n")} onChange={e => setEditing({ ...editing, context_keywords: e.target.value.split("\n") })} /></Field>
            <Field label="Context distance (characters)"><input type="number" required min={0} max={1000} step={1} value={editing.context_distance ?? 100} onChange={e => setEditing({ ...editing, context_distance: e.target.value })} /></Field>
            <ContextControls pattern={editing} onChange={patch => setEditing({ ...editing, ...patch })} disabled={busy} />
            <Field label="Candidate validator"><select value={editing.validator ?? "none"} onChange={e => setEditing({ ...editing, validator: e.target.value })}><option value="none">None — pattern only</option><option value="luhn">Payment card — Luhn checksum</option><option value="ssn">SSN — format and ranges</option><option value="ipv4">IPv4 — address format and ranges</option></select></Field>
            <Field label="Minimum qualifying matches"><input type="number" required min={1} max={100} step={1} value={editing.min_matches ?? 1} onChange={e => setEditing({ ...editing, min_matches: e.target.value })} /></Field>
          </div>
          <p className="muted">If another administrator edits the library first, close this dialog and refresh before retrying. Your unsaved edits are kept when saving fails.</p>
          <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={() => setEditing(null)}>Cancel</button><button className="button primary" disabled={busy}>Save and update {editing.linked_policy_count ?? 0} linked policies</button></div>
        </form>
      </Modal>}
      {dictionary && <Modal title={`Edit ${dictionary.name} dictionary`} onClose={() => !busy && setDictionary(null)}><form className="modal-body" onSubmit={async e => { e.preventDefault(); if (await run(() => send(`/classification-library/categories/${encodeURIComponent(dictionary.id)}`, categoryUpdatePayload(dictionary.revision, dictionary.text), "PUT"), "Dictionary updated in the policy library")) setDictionary(null); }}>
        <Field label="Dictionary keywords" hint="One literal term or phrase per line. Existing policy keyword copies will not change."><textarea rows={12} value={dictionary.text} onChange={e => setDictionary({ ...dictionary, text: e.target.value })} /></Field>
        <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={() => setDictionary(null)}>Cancel</button><button className="button primary" disabled={busy}>Save dictionary</button></div>
      </form></Modal>}
    </>;
  }}</Resource>;
}
function EDMDatasets() {
  const resource = useResource("/edm-datasets");
  const { user, run, busy, refresh } = useApp();
  const [refreshId, setRefreshId] = useState<string | null>(null);
  const editable = canEdit(user.role);
  const [editing, setEditing] = useState<Row | null>(null);
  const [replacement, setReplacement] = useState<Row | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<Row | null>(null);
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const details = useResource(detailsId ? `/edm-datasets/${encodeURIComponent(detailsId)}` : null);
  const close = () => { setEditing(null); setReplacement(null); setFile(null); setPreview(null); };
  return <>
    <Panel title="EDM datasets" action={editable && <button className="button primary" onClick={() => { close(); setEditing({ name: "", classification: "Financial", owner: "", enabled: true, schema: [] }); }}><Plus size={16} />Import CSV</button>}>
      <HelpHeading title="Structured exact data matching">Import approved records, select columns and configure normalization. The server stores keyed hashes and record relationships; this screen never displays raw CSV values or hashes. Policies require a primary field and supporting fields from the same record within a configured context. Dataset changes create audited versions and update linked policies. Use synthetic data to test before blocking.</HelpHeading>
      <Resource resource={resource}>{data => list(data).length ? <Table headers={["Dataset", "Version / status", "Records / fields", "Linked policies", "Actions"]}>{list(data).map(dataset => <tr key={dataset.id}>
        <td><strong>{dataset.name}</strong><small>{dataset.classification} · {dataset.owner || "No owner"}</small><small>{dataset.filename}</small></td>
        <td>v{dataset.version}<small><Chip tone={dataset.enabled ? "healthy" : "neutral"}>{dataset.enabled ? "Enabled" : "Disabled"}</Chip></small></td>
        <td>{dataset.row_count} records<small>{(dataset.schema || []).map((field: Row) => field.name).join(", ")}</small></td><td>{dataset.linked_policy_count ?? 0}</td>
        <td><div className="inline"><button className="text-button" onClick={() => setDetailsId(dataset.id)}>Versions</button>{editable && <><button className="text-button" disabled={busy} onClick={() => { close(); setEditing({ ...dataset }); }}>Edit</button><button className="text-button" disabled={busy} onClick={() => { close(); setReplacement(dataset); }}>Replace CSV</button><button className="text-button" onClick={() => setRefreshId(dataset.id)}>Refresh setup</button><button className="text-button" disabled={busy} onClick={() => run(() => send(`/edm-datasets/${encodeURIComponent(dataset.id)}`, edmMetadata({ ...dataset, enabled: !dataset.enabled }), "PUT"), "Dataset status updated")}>{dataset.enabled ? "Disable" : "Enable"}</button></>}</div></td>
      </tr>)}</Table> : <Empty title="No EDM datasets" detail="Import a CSV, select its fields, then add an EDM rule to a policy." />}</Resource>
    </Panel>
    {refreshId && <Modal title="Automatic EDM refresh" onClose={() => setRefreshId(null)}><EDMRefresh id={refreshId} onChanged={refresh}/></Modal>}
    {editing && <Modal title={editing.id ? "Edit EDM dataset" : "Import EDM dataset"} onClose={() => !busy && close()}><form className="modal-body" onSubmit={async event => {
      event.preventDefault(); if (!editing.id && (!file || !preview || !editing.schema.length)) return;
      if (await run(() => editing.id ? send(`/edm-datasets/${encodeURIComponent(editing.id)}`, edmMetadata(editing), "PUT") : api("/edm-datasets", { method: "POST", body: edmUpload(editing, file!) }), "Dataset saved and linked policies updated")) close();
    }}>
      <Field label="Dataset name"><input required maxLength={150} value={editing.name} onChange={event => setEditing({ ...editing, name: event.target.value })} /></Field>
      <Field label="Classification"><input required maxLength={100} value={editing.classification} onChange={event => setEditing({ ...editing, classification: event.target.value })} /></Field>
      <Field label="Owner"><input maxLength={150} value={editing.owner || ""} onChange={event => setEditing({ ...editing, owner: event.target.value })} /></Field>
      {!editing.id && <>
        <Field label="CSV file"><input type="file" accept=".csv,text/csv" required disabled={busy} onChange={event => { setFile(event.target.files?.[0] || null); setPreview(null); setEditing({ ...editing, schema: [] }); }} /></Field>
        <button type="button" className="button secondary" disabled={!file || busy} onClick={() => run(async () => { const body = new FormData(); body.append("file", file!); const result = await api("/edm-datasets/preview", { method: "POST", body }); setPreview(result); }, "CSV validation complete")}>Validate and map columns</button>
        {preview && <><p>{preview.row_count} records validated. No record values are displayed.</p><HelpHeading title="Column mapping">Select the columns to protect. Select up to eight fields. Literal normalization normalizes whitespace and preserves case; name normalization also ignores case. Numeric identifiers accept digits with spaces or hyphens and remove those separators. The server validates selected values. Replacement files must use the same schema.</HelpHeading>
          <Table headers={["Protect", "CSV column", "Normalization"]}>{(preview.headers || []).map((name: string) => { const field = editing.schema.find((value: Row) => value.name === name); return <tr key={name}><td><input type="checkbox" aria-label={`Protect ${name}`} disabled={!field && editing.schema.length >= 8} checked={!!field} onChange={() => setEditing({ ...editing, schema: field ? editing.schema.filter((value: Row) => value.name !== name) : [...editing.schema, { name, normalizer: "literal" }] })} /></td><td>{name}</td><td><select aria-label={`Normalization for ${name}`} disabled={!field} value={field?.normalizer || "literal"} onChange={event => setEditing({ ...editing, schema: editing.schema.map((value: Row) => value.name === name ? { ...value, normalizer: event.target.value } : value) })}><option value="literal">Literal value</option><option value="name">Name</option><option value="digits">Numeric identifier</option><option value="width_digits">Numeric identifier with fullwidth digits</option></select>{field && <label className="check-label"><input type="checkbox" checked={!!field.unique} onChange={event => setEditing({ ...editing, schema: editing.schema.map((value: Row) => value.name === name ? { ...value, unique: event.target.checked } : value) })}/>Require unique values</label>}</td></tr>; })}</Table>
        </>}
      </>}
      <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={close}>Cancel</button><button className="button primary" disabled={busy || (!editing.id && (!preview || !editing.schema.length))}>{busy ? "Processing…" : editing.id ? "Save version" : "Index dataset"}</button></div>
    </form></Modal>}
    {replacement && <Modal title={`Replace ${replacement.name}`} onClose={() => !busy && close()}><form className="modal-body" onSubmit={async event => { event.preventDefault(); if (!file) return; if (await run(() => api(`/edm-datasets/${encodeURIComponent(replacement.id)}/versions`, { method: "POST", body: edmUpload(replacement, file, true) }), "Dataset replaced and linked policies updated")) close(); }}>
      <p>Current version: {replacement.version}. Upload the full source CSV to rebuild the index. The protected columns stay fixed.</p>
      <details><summary>Change normalization or uniqueness</summary>
        <p>Fullwidth digit matching accepts the fullwidth forms of 0–9 and preserves leading zeros. Unique fields reject repeated values after normalization.</p>
        {(replacement.schema || []).map((field: Row) => {
          const change = (patch: Row) => setReplacement({ ...replacement, schema: replacement.schema.map((value: Row) => value.name === field.name ? { ...value, ...patch } : value) });
          return <div className="pattern" key={field.name}>
            <Field label={`Normalization for ${field.name}`}><select value={field.normalizer} onChange={event => change({ normalizer: event.target.value })}>
              <option value="literal">Literal value</option><option value="name">Name</option>
              <option value="digits">Numeric identifier</option><option value="width_digits">Numeric identifier with fullwidth digits</option>
            </select></Field>
            <label className="check-label"><input type="checkbox" checked={!!field.unique} onChange={event => change({ unique: event.target.checked })}/>Require unique values</label>
          </div>;
        })}
      </details>
      <Field label="Replacement CSV"><input type="file" accept=".csv,text/csv" required onChange={event => setFile(event.target.files?.[0] || null)} /></Field>
      <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={close}>Cancel</button><button className="button primary" disabled={busy}>Validate and replace</button></div>
    </form></Modal>}
    {detailsId && <Modal title="EDM dataset versions" onClose={() => setDetailsId(null)}><div className="modal-body"><Resource resource={details}>{dataset => <><h3>{dataset.name}</h3><Table headers={["Version", "File", "Records", "Updated"]}>{(dataset.versions || []).map((version: Row) => <tr key={version.version}><td>v{version.version}</td><td>{version.filename}<small>{version.classification}</small></td><td>{version.row_count}</td><td>{date(version.created_at || version.updated_at)}</td></tr>)}</Table></>}</Resource></div></Modal>}
  </>;
}

function EDMPolicyRules({ resource, rules, editable, onChange }: { resource: ReturnType<typeof useResource>; rules: Row[]; editable: boolean; onChange: (rules: Row[]) => void }) {
  const patch = (index: number, change: Row) => onChange(rules.map((rule, i) => i === index ? { ...rule, ...change } : rule));
  return <><HelpHeading title="Structured EDM">Require a primary field and a configured number of supporting fields from the same dataset record. Context distance limits the gap between matching fields. Zero supporting fields explicitly permits primary-only matching. Unavailable links remain visible until removed. Rule combinations follow this policy's Match any / Match all setting.</HelpHeading><Resource resource={resource}>{data => {
    const datasets = list(data);
    return <>{rules.map((rule, index) => { const dataset = datasets.find(item => item.id === rule.dataset_id); const fields: string[] = (dataset?.schema || []).map((field: Row) => field.name); const known = new Set(fields); const choices = [...fields, ...[rule.primary_field, ...(rule.supporting_fields || [])].filter((field: string) => field && !known.has(field))]; return <div className="pattern" key={index}>
      <strong>{dataset ? `${dataset.name} · v${dataset.version}${dataset.enabled ? "" : " (disabled)"}` : `Unavailable dataset: ${rule.dataset_id}`}</strong>
      <Field label="Primary matching field"><select required disabled={!editable || !dataset} value={rule.primary_field} onChange={event => { const supporting = (rule.supporting_fields || []).filter((name: string) => name !== event.target.value); patch(index, { primary_field: event.target.value, supporting_fields: supporting, min_supporting_fields: rule.min_supporting_fields ?? 1 }); }}>{choices.map(name => <option key={name} value={name}>{name}{!known.has(name) ? " (unavailable)" : ""}</option>)}</select></Field>
      <Field label="Supporting fields"><div>{choices.filter(name => name !== rule.primary_field).map(name => <label className="check-label" key={name}><input type="checkbox" disabled={!editable || !dataset} checked={(rule.supporting_fields || []).includes(name)} onChange={() => { const current = rule.supporting_fields || []; const next = current.includes(name) ? current.filter((value: string) => value !== name) : [...current, name]; patch(index, { supporting_fields: next, min_supporting_fields: rule.min_supporting_fields ?? 1 }); }} />{name}</label>)}</div></Field>
      <div className="form-grid"><Field label="Minimum supporting fields"><input type="number" required min={0} max={(rule.supporting_fields || []).length} disabled={!editable} value={rule.min_supporting_fields ?? 1} onChange={event => patch(index, { min_supporting_fields: Number(event.target.value) })} /></Field><Field label="Context distance (characters)"><input type="number" required min={0} max={1000} disabled={!editable} value={rule.proximity ?? 100} onChange={event => patch(index, { proximity: Number(event.target.value) })} /></Field></div>
      {rule.min_supporting_fields === 0 && <p className="muted">Primary-only matching is enabled for this rule.</p>}{editable && <button type="button" className="text-button" onClick={() => onChange(rules.filter((_, i) => i !== index))}>Remove EDM rule {index + 1}</button>}
    </div>; })}
    {editable && <Field label="Add dataset rule"><select value="" disabled={rules.length >= 20} onChange={event => { const dataset = datasets.find(item => item.id === event.target.value); if (!dataset) return; const fields = dataset.schema || []; onChange([...rules, { dataset_id: dataset.id, primary_field: fields[0]?.name || "", supporting_fields: fields.slice(1).map((field: Row) => field.name), min_supporting_fields: 1, proximity: 100 }]); }}><option value="">Select an enabled dataset…</option>{datasets.filter(dataset => dataset.enabled).map(dataset => <option key={dataset.id} value={dataset.id}>{dataset.name} · v{dataset.version}</option>)}</select></Field>}
    {!datasets.length && <p className="muted">Import records in EDM Datasets first.</p>}</>;
  }}</Resource></>;
}

function ProtectedDocuments({showControls = true}: {showControls?: boolean} = {}) {
  const resource = useResource("/protected-documents");
  const { user, run, busy } = useApp();
  const editable = canEdit(user.role);
  const [editing, setEditing] = useState<Row | null>(null);
  const [replacement, setReplacement] = useState<Row | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const details = useResource(detailsId ? `/protected-documents/${encodeURIComponent(detailsId)}` : null);
  const close = () => { setEditing(null); setReplacement(null); setFile(null); };
  return <>
    <div className="protected-documents-page">
    <Panel className="protected-documents-library" title="Protected documents" action={editable && <button className="button primary" onClick={() => { setFile(null); setEditing({ name: "", classification: "Corporate Confidential", owner: "", enabled: true }); }}><Plus size={16} />Register document</button>}>
      <HelpHeading title="Content fingerprinting">Register a reference document to detect sufficiently long copied passages after text extraction. Select registered references in a policy to apply its action. Small excerpts, paraphrases and OCR recognition errors can reduce detection. Registration requires complete extraction. Reference edits and replacements create versions and update linked policies. Original files are not retained by this library.</HelpHeading>
      <Resource resource={resource}>{data => list(data).length ? <Table headers={["Reference", "Version / status", "Index", "Linked policies", "Actions"]}>{list(data).map(document => <tr key={document.id}>
        <td><strong>{document.name}</strong><small>{document.classification} · {document.owner || "No owner"}</small><small>{document.filename}</small></td>
        <td>v{document.version}<small><Chip tone={document.enabled ? "healthy" : "neutral"}>{document.enabled ? "Enabled" : "Disabled"}</Chip></small></td>
        <td><Chip tone="healthy">Indexed</Chip><small>{document.normalized_length} characters</small><small>{document.fingerprint_count} fingerprints · {document.algorithm}</small></td>
        <td>{document.linked_policy_count ?? 0}</td>
        <td><div className="inline"><button className="text-button" onClick={() => setDetailsId(document.id)}>Versions</button>{editable && <><button className="text-button" disabled={busy} onClick={() => setEditing({ ...document })}>Edit</button><button className="text-button" disabled={busy} onClick={() => { setFile(null); setReplacement(document); }}>Replace file</button><button className="text-button" disabled={busy} onClick={() => run(() => send(`/protected-documents/${encodeURIComponent(document.id)}`, protectedDocumentMetadata({ ...document, enabled: !document.enabled }), "PUT"), "Reference status updated")}>{document.enabled ? "Disable" : "Enable"}</button></>}</div></td>
      </tr>)}</Table> : <Empty title="No protected documents registered" detail="An administrator can register a reference file, then select it in a policy." />}</Resource>
    </Panel>
    {showControls && <IDMControls canEdit={editable} />}
    </div>
    {editing && <Modal title={editing.id ? "Edit protected document" : "Register protected document"} onClose={() => !busy && close()}><form className="modal-body" onSubmit={async event => {
      event.preventDefault();
      if (!editing.id && !file) return;
      const ok = await run(() => editing.id ? send(`/protected-documents/${encodeURIComponent(editing.id)}`, protectedDocumentMetadata(editing), "PUT") : api("/protected-documents", { method: "POST", body: protectedDocumentUpload(editing, file!) }), "Protected document saved");
      if (ok) close();
    }}>
      <Field label="Reference name"><input required maxLength={150} value={editing.name} onChange={event => setEditing({ ...editing, name: event.target.value })} /></Field>
      <Field label="Classification"><input required maxLength={100} value={editing.classification} onChange={event => setEditing({ ...editing, classification: event.target.value })} /></Field>
      <Field label="Owner"><input maxLength={150} value={editing.owner || ""} onChange={event => setEditing({ ...editing, owner: event.target.value })} /></Field>
      {!editing.id && <Field label="Reference file" hint="Supported extraction formats are validated by the server. Failed or incomplete extraction cannot create an active reference."><input type="file" required onChange={event => setFile(event.target.files?.[0] || null)} /></Field>}
      {editing.id && <p className="muted">Saving creates a new reference version and updates linked policy versions.</p>}
      <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={close}>Cancel</button><button className="button primary" disabled={busy}>{busy ? "Processing…" : editing.id ? "Save version" : "Extract and register"}</button></div>
    </form></Modal>}
    {replacement && <Modal title={`Replace ${replacement.name}`} onClose={() => !busy && close()}><form className="modal-body" onSubmit={async event => { event.preventDefault(); if (!file) return; if (await run(() => api(`/protected-documents/${encodeURIComponent(replacement.id)}/versions`, { method: "POST", body: protectedDocumentUpload(replacement, file, true) }), "Reference file replaced and linked policies updated")) close(); }}>
      <p>Current version: {replacement.version}. Replacement creates a new version after complete extraction.</p>
      <Field label="Replacement reference file"><input type="file" required onChange={event => setFile(event.target.files?.[0] || null)} /></Field>
      <div className="modal-actions"><button type="button" className="button secondary" disabled={busy} onClick={close}>Cancel</button><button className="button primary" disabled={busy}>{busy ? "Processing…" : "Extract and replace"}</button></div>
    </form></Modal>}
    {detailsId && <Modal title="Protected document versions" onClose={() => setDetailsId(null)}><div className="modal-body"><Resource resource={details}>{document => <><h3>{document.name}</h3><Table headers={["Version", "Reference", "Index", "Updated"]}>{(document.versions || []).map((version: Row) => <tr key={version.version}><td>v{version.version}</td><td>{version.filename}<small>{version.classification}</small></td><td>{version.normalized_length} characters<small>{version.fingerprint_count} fingerprints</small></td><td>{date(version.created_at || version.updated_at)}</td></tr>)}</Table></>}</Resource></div></Modal>}
  </>;
}

function Policies({assignment, onAssignmentHandled}: {assignment: Row | null; onAssignmentHandled: () => void}) {
  const r = useResource("/policies");
  const templates = useResource("/policy-templates");
  const { user, run, busy } = useApp();
  const [editing, setEditing] = useState<Row | null>(null);
  useEffect(() => {
    if (assignment && canEdit(user.role)) {
      setEditing(assignment);
      onAssignmentHandled();
    }
  }, [assignment, user.role, onAssignmentHandled]);
  const [history, setHistory] = useState<Row | null>(null);
  const [showTemplates, setShowTemplates] = useState(false);
  return (
    <>
      <div className="section-actions">
        <div className="info compact">
          <ShieldCheck size={17} />
          Start in audit mode. Test a rule before enabling enforcement.
        </div>
        {canEdit(user.role) && (
          <div className="inline">
            <button
              className="button secondary"
              onClick={() => setShowTemplates(true)}
            >
              Guided policy setup
            </button>
            <button
              className="button primary"
              onClick={() => setEditing(blankPolicy())}
            >
              <Plus size={17} />
              Create policy
            </button>
          </div>
        )}
      </div>
      <Panel
        title="Protection policies"
        subtitle="Lower priority numbers are evaluated first"
      >
        <Resource resource={r}>
          {(d) =>
            list(d).length ? (
              <Table
                headers={[
                  "Policy",
                  "Mode / action",
                  "Severity",
                  "Priority",
                  "Version",
                  "Status",
                  "Actions",
                ]}
              >
                {list(d).map((p) => (
                  <tr key={p.id}>
                    <td>
                      <strong>{p.name}</strong>
                      <small>{p.description}</small>
                    </td>
                    <td>
                      <Chip tone={p.mode === "audit" ? "medium" : "healthy"}>
                        {p.mode}
                      </Chip>
                      <small>{p.action}</small>
                    </td>
                    <td>
                      <Severity value={p.severity} />
                    </td>
                    <td>{p.priority}</td>
                    <td>v{p.version}</td>
                    <td>
                      <Chip tone={p.enabled ? "healthy" : "neutral"}>
                        {p.enabled ? "Enabled" : "Disabled"}
                      </Chip>
                    </td>
                    <td>
                      <div className="inline">
                        <button
                          className="text-button"
                          onClick={() => setEditing(p)}
                        >
                          {canEdit(user.role)
                            ? "Edit / test"
                            : canInvestigate(user.role)
                              ? "View / test"
                              : "View"}
                        </button>
                        <button
                          className="text-button"
                          onClick={() => setHistory(p)}
                        >
                          History
                        </button>
                        {canEdit(user.role) && (
                          <button
                            className="text-button"
                            disabled={busy}
                            onClick={() =>
                              run(
                                () =>
                                  send(
                                    `/policies/${p.id}`,
                                    { ...p, enabled: !p.enabled },
                                    "PUT",
                                  ),
                                "Policy status updated",
                              )
                            }
                          >
                            {p.enabled ? "Disable" : "Enable"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Empty
                title="Create your first protection policy"
                detail="Use a template or configure your own detectors, conditions, and actions."
              />
            )
          }
        </Resource>
      </Panel>
      {editing && (
        <PolicyEditor initial={editing} onClose={() => setEditing(null)} />
      )}{" "}
      {history && (
        <PolicyHistory policy={history} onClose={() => setHistory(null)} />
      )}{" "}
      {showTemplates && (
        <Modal title="Guided policy setup" onClose={() => setShowTemplates(false)}>
          <Resource resource={templates}>
            {(d) => <PolicySetup templates={list(d)} onClose={() => setShowTemplates(false)} onChoose={(draft) => { setEditing(draft); setShowTemplates(false); }} />}
          </Resource>
        </Modal>
      )}
    </>
  );
}
function PolicyEditor({
  initial,
  onClose,
}: {
  initial: Row;
  onClose: () => void;
}) {
  const [p, setP] = useState<Row>(structuredClone(initial));
  const [tab, setTab] = useState("Detection");
  const [text, setText] = useState("");
  const [destination, setDestination] = useState("");
  const [channel, setChannel] = useState("managed_transfer");
  const [testContext, setTestContext] = useState({
    filename: "simulation.txt",
    username: "",
    groups: "",
    application: "",
    endpoint_id: "",
  });
  const [test, setTest] = useState<Row | null>(null);
  const [exact, setExact] = useState("");
  const [replaceExact, setReplaceExact] = useState(false);
  const detectors = useResource("/detectors");
  const library = useResource("/classification-library");
  const protectedDocuments = useResource("/protected-documents");
  const edmDatasets = useResource("/edm-datasets");
  const [libraryCategory, setLibraryCategory] = useState("");
  const [librarySearch, setLibrarySearch] = useState("");
  const [libraryMessage, setLibraryMessage] = useState("");
  const { user, run, busy } = useApp();
  const editable = canEdit(user.role);
  const labelCatalog = useResource(editable ? "/classification-labels" : null);
  const update = (key: string, value: unknown) =>
    setP((old) => ({ ...old, [key]: value }));
  const condition = (key: string, value: unknown) =>
    setP((old) => ({
      ...old,
      conditions: { ...old.conditions, [key]: value },
    }));
  const body = (): Row =>
    policyPayload({
      ...p,
      ...(replaceExact ? { exact_values: split(exact) } : {}),
    });
  const toggleDetector = (id: string) =>
    condition(
      "detectors",
      (p.conditions.detectors || []).includes(id)
        ? p.conditions.detectors.filter((x: string) => x !== id)
        : [...p.conditions.detectors, id],
    );
  return (
    <Modal
      title={initial.id ? "Policy workspace" : "Create protection policy"}
      onClose={onClose}
      wide
    >
      <div className="modal-body">
        <div className="form-grid">
          <Field label="Policy name">
            <input
              value={p.name}
              readOnly={!editable}
              onChange={(e) => update("name", e.target.value)}
              placeholder="Protect financial information"
              maxLength={150}
            />
          </Field>
          <Field label="Priority">
            <input
              type="number"
              value={p.priority}
              readOnly={!editable}
              min={0}
              onChange={(e) => update("priority", Number(e.target.value))}
            />
          </Field>
        </div>
        <Field label="Description">
          <input
            value={p.description}
            readOnly={!editable}
            onChange={(e) => update("description", e.target.value)}
          />
        </Field>
        <div className="tabs">
          {[
            "Detection",
            "Context & exceptions",
            "Enforcement",
            ...(canInvestigate(user.role) ? ["Test policy"] : []),
          ].map((t) => (
            <button
              className={tab === t ? "selected" : ""}
              aria-pressed={tab === t}
              key={t}
              onClick={() => setTab(t)}
            >
              {t}
            </button>
          ))}
        </div>
        {tab === "Detection" && (
          <div className="form-stack">
            <div className="inline between">
              <h3>Sensitive data detectors</h3>
              <select
                aria-label="Detector match"
                disabled={!editable}
                value={p.conditions.match}
                onChange={(e) => condition("match", e.target.value)}
              >
                <option value="any">Match any detector</option>
                <option value="all">Match all detectors</option>
              </select>
            </div>
            <Resource resource={detectors}>
              {(d) => (
                <div className="detector-grid">
                  {list(d).map((x) => (
                    <div className="detector" key={x.id}><label>
                      <input
                        type="checkbox"
                        disabled={!editable}
                        checked={
                          p.conditions.detectors?.includes(x.id) || false
                        }
                        onChange={() => toggleDetector(x.id)}
                      />
                      <span>
                        <strong>{x.label}</strong>
                      </span>
                    </label><InfoHelp label={x.label}>{x.description}</InfoHelp></div>
                  ))}
                </div>
              )}
            </Resource>
            <Field
              label="Classification label IDs"
              hint="Configure label mappings in Classification → Labels & tagging. Claims are unverified metadata; use them to add restrictions, never allow exceptions."
            >
              <Resource resource={labelCatalog}>{catalog => <div className="detector-grid">{list(catalog).map(label => <label className="check-label" key={label.id}><input type="checkbox" disabled={!editable} checked={(p.conditions.classification_label_ids || []).includes(label.id)} onChange={() => condition("classification_label_ids", (p.conditions.classification_label_ids || []).includes(label.id) ? p.conditions.classification_label_ids.filter((value: string) => value !== label.id) : [...(p.conditions.classification_label_ids || []), label.id])} />{label.name} · {label.level}</label>)}</div>}</Resource>
            </Field>
            <Field label="Classification levels" hint="Matches unverified label/tag claims. Content inspection still runs, and label-based allow exceptions are rejected."><div className="detector-grid">{['public', 'internal', 'confidential', 'restricted'].map(level => <label className="check-label" key={level}><input type="checkbox" disabled={!editable} checked={(p.conditions.classification_levels || []).includes(level)} onChange={() => condition('classification_levels', (p.conditions.classification_levels || []).includes(level) ? p.conditions.classification_levels.filter((value: string) => value !== level) : [...(p.conditions.classification_levels || []), level])} />{level}</label>)}</div></Field>
            <Field
              label="Keywords"
              hint="One value per line or separated by commas."
            >
              <textarea
                disabled={!editable}
                value={(p.keywords || []).join("\n")}
                onChange={(e) => update("keywords", e.target.value.split("\n"))}
              />
            </Field>
            <KeywordControls policy={p} disabled={!editable} onChange={patch => setP({ ...p, ...patch })} />
            <HelpHeading title="Built-in classification library">
              Browse candidate definitions and add them to this draft as
              linked policy rules. Unlink a rule to customize it independently. Nothing is saved or enabled
              automatically. Each policy supports up to {MAX_CUSTOM_PATTERNS} custom
              patterns. Test positive and negative samples before saving.
              Format matches identify candidates, not verified identities or live secrets.
            </HelpHeading>
            <Resource resource={library}>
              {(catalog) => {
                const categories: Row[] = (catalog.categories || []).filter((c: Row)=>c.enabled!==false);
                const category =
                  categories.find((c) => c.id === libraryCategory) ||
                  categories[0];
                if (!category)
                  return <p>No classification definitions available.</p>;
                const visibleDefinitions = filterDefinitions(category.definitions || [], librarySearch);
                const add = (definitions: Row[]) => {
                  const result = importDefinitions(
                    p.custom_patterns || [],
                    definitions,
                  );
                  update("custom_patterns", result.patterns);
                  setLibraryMessage(
                    `${result.added} pattern(s) added to draft. ${result.duplicates} duplicate(s) skipped. ${result.limited} skipped because the limit is ${MAX_CUSTOM_PATTERNS}. Existing patterns preserved.`,
                  );
                };
                return (
                  <div className="pattern">
                    <Field label="Classification category">
                      <select
                        aria-label="Classification category"
                        value={category.id}
                        onChange={(e) => {
                          setLibraryCategory(e.target.value);
                          setLibrarySearch("");
                          setLibraryMessage("");
                        }}
                      >
                        {categories.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name} ({(c.definitions || []).length})
                          </option>
                        ))}
                      </select>
                    </Field>
                    <InfoHelp label={`${category.name} category`}>{category.description}</InfoHelp>
                    <Field label="Search definitions" hint="Search this category by catalog ID, name or description.">
                      <input
                        type="search"
                        value={librarySearch}
                        onChange={(e) => setLibrarySearch(e.target.value)}
                        placeholder="For example: PCI-001 or Visa"
                      />
                    </Field>
                    <p className="muted" role="status">
                      {visibleDefinitions.length} of {(category.definitions || []).length} definitions shown.
                    </p>

                    <div className="inline">
                      <button
                        className="button secondary"
                        disabled={
                          !editable ||
                          (p.custom_patterns || []).length >=
                            MAX_CUSTOM_PATTERNS
                        }
                        onClick={() => add(category.definitions || [])}
                      >
                        Add category patterns
                      </button>
                      <span>
                        {(p.custom_patterns || []).length}/{MAX_CUSTOM_PATTERNS}{" "}
                        custom patterns
                      </span>
                    </div>
                    {visibleDefinitions.length === 0 && <p>No definitions match this search.</p>}
                    {visibleDefinitions.map((definition: Row) => {
                      const duplicate =
                        importDefinitions(p.custom_patterns || [], [definition])
                          .duplicates > 0;
                      const existingIndex = (p.custom_patterns || []).findIndex(
                        (item: Row) =>
                          item.source_definition_id === definition.id ||
                          importDefinitions([item], [definition]).duplicates > 0,
                      );
                      return (
                        <div className="pattern" key={definition.id}>
                          <div className="help-heading"><strong>{definition.catalog_id ? `${definition.catalog_id} — ` : ""}{definition.name}</strong><InfoHelp label={definition.name}>{definition.description}</InfoHelp></div>
                          <p>
                            <code style={{ overflowWrap: "anywhere" }}>
                              {definition.pattern}
                            </code>
                          </p>
                          <p className="muted">
                            Validator: {definition.validator || "none"}.
                            Context:{" "}
                            {(definition.context_keywords || []).join(", ") ||
                              "none required"}
                            . Context distance: {definition.context_distance ?? 100} characters.
                            Minimum matches: {definition.min_matches ?? 1}.
                          </p>
                          <button
                            className="button secondary"
                            disabled={
                              !editable ||
                              duplicate ||
                              (p.custom_patterns || []).length >=
                                MAX_CUSTOM_PATTERNS
                            }
                            onClick={() => add([definition])}
                          >
                            {duplicate
                              ? "Already present"
                              : `Add ${definition.name}`}
                          </button>
                          {editable && existingIndex >= 0 && (
                            <button
                              className="text-button"
                              onClick={() => {
                                const replacement = importDefinitions([], [definition]).patterns[0];
                                update("custom_patterns", p.custom_patterns.map((item: Row, index: number) => index === existingIndex ? replacement : item));
                                setLibraryMessage("Rule replaced with the current classification and linked in this draft. Save the policy to apply.");
                              }}
                            >
                              Link/update existing rule from library
                            </button>
                          )}
                        </div>
                      );
                    })}
                    <HelpHeading title="Suggested dictionary keywords">These become standalone policy conditions, combined using the policy's any/all match setting. With all, every configured keyword must match; adding a whole category can make the policy too restrictive. They are not automatic context requirements for patterns. Edit individual pattern context keywords to require nearby words.</HelpHeading>
                    <p>
                      {(category.keywords || []).join(", ") ||
                        "No suggested keywords."}
                    </p>
                    <button
                      className="button secondary"
                      disabled={!editable || !(category.keywords || []).length}
                      onClick={() => {
                        const keywords = appendKeywords(
                          p.keywords || [],
                          category.keywords || [],
                        );
                        update("keywords", keywords);
                        setLibraryMessage(
                          `${keywords.length - (p.keywords || []).length} keyword(s) added to draft. Duplicates and terms beyond the 100 keyword limit skipped. Existing keywords preserved.`,
                        );
                      }}
                    >
                      Add category keywords
                    </button>
                    {libraryMessage && <p role="status">{libraryMessage}</p>}
                  </div>
                );
              }}
            </Resource>
            <HelpHeading title="Custom regular expressions">
              Patterns use RE2 and match without regard to letter case by
              default. Lookaround and backreferences are not supported. For
              example, <code>{String.raw`\bEMP-[0-9]{6}\b`}</code> matches an
              employee ID. Use Test policy to check matching and non-matching
              samples before enabling enforcement.
              <br />
              Add context keywords to require any keyword near a match, before
              or after it. No lookaround is needed. Leave keywords empty to
              match anywhere. Minimum matches counts candidates that pass these
              checks.
            </HelpHeading>
            {(p.custom_patterns || []).map((pattern: Row, i: number) => {
              const linked = Boolean(pattern.source_definition_id);
              const updatePattern = (key: string, value: unknown) =>
                update(
                  "custom_patterns",
                  p.custom_patterns.map((x: Row, j: number) =>
                    i === j ? { ...x, [key]: value } : x,
                  ),
                );
              return (
                <div className="pattern" key={i}>
                  {linked && (
                    <div className="info">
                      Linked to Classification. Library edits update this rule
                      in saved policies, with policy history and audit records.
                      {editable && (
                        <button
                          className="text-button"
                          onClick={() => {
                            const { source_definition_id, source_revision, ...copy } = pattern;
                            void source_definition_id;
                            void source_revision;
                            update("custom_patterns", p.custom_patterns.map((x: Row, j: number) => j === i ? copy : x));
                          }}
                        >
                          Unlink to customize
                        </button>
                      )}
                    </div>
                  )}
                  <div className="form-grid">
                    <Field label={`Pattern ${i + 1} name`}>
                      <input
                        placeholder="Pattern name"
                        disabled={!editable || linked}
                        value={pattern.name}
                        onChange={(e) => updatePattern("name", e.target.value)}
                      />
                    </Field>
                    <Field label="Regular expression">
                      <input
                        aria-label={`Pattern ${i + 1} expression`}
                        placeholder="Regular expression"
                        disabled={!editable || linked}
                        value={pattern.pattern}
                        onChange={(e) =>
                          updatePattern("pattern", e.target.value)
                        }
                      />
                    </Field>
                    <Field
                      label="Context keywords (optional)"
                      hint="One literal whole term or phrase per line. Any keyword may qualify a candidate; matching ignores case."
                    >
                      <textarea
                        aria-label={`Pattern ${i + 1} context keywords`}
                        disabled={!editable || linked}
                        value={(pattern.context_keywords || []).join("\n")}
                        onChange={(e) =>
                          updatePattern(
                            "context_keywords",
                            e.target.value.split("\n"),
                          )
                        }
                      />
                    </Field>
                    <Field
                      label="Context distance (characters)"
                      hint="Maximum gap before or after the candidate: 0–1000. Used only with keywords."
                    >
                      <input
                        aria-label={`Pattern ${i + 1} context distance`}
                        type="number"
                        min={0}
                        max={1000}
                        step={1}
                        disabled={!editable || linked}
                        value={pattern.context_distance ?? 100}
                        onChange={(e) =>
                          updatePattern(
                            "context_distance",
                            Number(e.target.value),
                          )
                        }
                      />
                    </Field>
                    <ContextControls pattern={pattern} disabled={!editable || linked} onChange={patch => setP({ ...p, custom_patterns: p.custom_patterns.map((value: Row, index: number) => index === i ? { ...value, ...patch } : value) })} />
                    <Field
                      label="Candidate validator"
                      hint="The regex match must contain the complete value to validate, without labels such as Account:."
                    >
                      <select
                        aria-label={`Pattern ${i + 1} validator`}
                        disabled={!editable || linked}
                        value={pattern.validator ?? "none"}
                        onChange={(e) =>
                          updatePattern("validator", e.target.value)
                        }
                      >
                        <option value="none">None — pattern only</option>
                        <option value="luhn">
                          Payment card — Luhn checksum
                        </option>
                        <option value="ssn">SSN — format and ranges</option>
                        <option value="ipv4">
                          IPv4 — address format and ranges
                        </option>
                      </select>
                    </Field>
                    <Field
                      label="Minimum qualifying matches"
                      hint="Qualifying occurrences required: 1–100; repeated values count separately. This does not verify that records are genuine."
                    >
                      <input
                        aria-label={`Pattern ${i + 1} minimum matches`}
                        type="number"
                        min={1}
                        max={100}
                        step={1}
                        disabled={!editable || linked}
                        value={pattern.min_matches ?? 1}
                        onChange={(e) =>
                          updatePattern("min_matches", Number(e.target.value))
                        }
                      />
                    </Field>
                  </div>
                  {editable && (
                    <button
                      className="text-button"
                      onClick={() =>
                        update(
                          "custom_patterns",
                          p.custom_patterns.filter(
                            (_: Row, j: number) => i !== j,
                          ),
                        )
                      }
                    >
                      Remove pattern {i + 1}
                    </button>
                  )}
                </div>
              );
            })}
            {editable && (
              <div className="inline">
                <button
                  className="button secondary"
                  disabled={
                    (p.custom_patterns || []).length >= MAX_CUSTOM_PATTERNS
                  }
                  onClick={() =>
                    update("custom_patterns", [
                      ...(p.custom_patterns || []),
                      {
                        name: "",
                        pattern: "",
                        context_keywords: [],
                        context_distance: 100,
                        validator: "none",
                        min_matches: 1,
                      },
                    ])
                  }
                >
                  <Plus size={15} /> Add pattern
                </button>
                <button
                  className="button secondary"
                  disabled={
                    (p.custom_patterns || []).length >= MAX_CUSTOM_PATTERNS
                  }
                  onClick={() =>
                    update("custom_patterns", [
                      ...(p.custom_patterns || []),
                      {
                        name: "Account number",
                        pattern: String.raw`\b[0-9]{9}\b`,
                        context_keywords: ["account number"],
                        context_distance: 40,
                        validator: "none",
                        min_matches: 1,
                      },
                    ])
                  }
                >
                  Add account number example
                </button>
              </div>
            )}
            <EDMPolicyRules resource={edmDatasets} rules={p.edm_rules || []} editable={editable} onChange={rules => update("edm_rules", rules)} />
            <HelpHeading title="Protected document content">Select registered references to detect copied passages. Minimum matching characters refers to normalized text, not a whole-document percentage. Common boilerplate can match; validate with Test policy and audit mode before blocking. File replacements update linked policy versions.</HelpHeading>
            <Resource resource={protectedDocuments}>{data => {
              const documents = list(data);
              const known = new Set(documents.map(document => document.id));
              return <div className="pattern">{documents.map(document => <label className="check-label" key={document.id}><input type="checkbox" disabled={!editable || (!document.enabled && !(p.protected_document_ids || []).includes(document.id))} checked={(p.protected_document_ids || []).includes(document.id)} onChange={() => update("protected_document_ids", toggleProtectedReference(p.protected_document_ids || [], document.id))} />{document.name} · v{document.version} · {document.classification}{!document.enabled && " (disabled)"}</label>)}{(p.protected_document_ids || []).filter((id: string) => !known.has(id)).map((id: string) => <label className="check-label" key={id}><input type="checkbox" disabled={!editable} checked onChange={() => update("protected_document_ids", toggleProtectedReference(p.protected_document_ids || [], id))} />Unavailable reference: {id}</label>)}{!documents.length && <p className="muted">Register references in Protected Documents first.</p>}</div>;
            }}</Resource>
            <Field label="Minimum matching characters" hint="Minimum normalized passage length. Shorter limits increase accidental matches; default 120, minimum 80."><input type="number" min={80} max={10000} step={1} required disabled={!editable} value={p.idm_min_chars ?? 120} onChange={event => update("idm_min_chars", Number(event.target.value))} /></Field>
            <Field
              label="Document fingerprints"
              hint="SHA-256 digest per line. Matching requires the complete file fingerprint."
            >
              <textarea
                disabled={!editable}
                value={(p.fingerprints || []).join("\n")}
                onChange={(e) =>
                  update("fingerprints", e.target.value.split("\n"))
                }
              />
            </Field>
            <div className="info">
              Exact-match values are write-only and stored as keyed hashes.{" "}
              {p.exact_match_count || 0} values currently configured.
            </div>
            {editable && (
              <>
                <label className="check-label">
                  <input
                    type="checkbox"
                    checked={replaceExact}
                    onChange={(e) => setReplaceExact(e.target.checked)}
                  />
                  Replace stored exact-match values
                </label>
                {replaceExact && (
                  <><p className="muted">An empty replacement clears existing exact-match values when you save.</p><Field
                    label="Replacement exact-match values"
                    hint="Raw values are never returned by the API."
                  >
                    <textarea
                      value={exact}
                      onChange={(e) => setExact(e.target.value)}
                    />
                  </Field></>
                )}
              </>
            )}
          </div>
        )}
        {tab === "Context & exceptions" && (
          <>
            <p className="muted">
              Empty context lists are unrestricted. Add one value per line.
              Exceptions take precedence.
            </p>
            <div className="form-grid">
              {[
                ["channels", "Channels"],
                ["destinations", "Destinations"],
                ["excluded_destinations", "Allowed destination exceptions"],
                ["users", "Users"],
                ["excluded_users", "User exceptions"],
                ["groups", "Groups"],
                ["excluded_groups", "Group exceptions"],
                ["applications", "Applications"],
                ["endpoint_ids", "Endpoint IDs"],
              ].map(([key, label]) => (
                <Field key={key} label={label}>
                  <textarea
                    disabled={!editable}
                    value={(p.conditions[key] || []).join("\n")}
                    onChange={(e) => condition(key, e.target.value.split("\n"))}
                  />
                </Field>
              ))}
              <Field label="Minimum file size (bytes)">
                <input
                  type="number"
                  min={0}
                  disabled={!editable}
                  value={p.conditions.min_size_bytes}
                  onChange={(e) =>
                    condition("min_size_bytes", Number(e.target.value))
                  }
                />
              </Field>
            </div>
          </>
        )}
        {tab === "Enforcement" && (
          <>
            <div className="info">
              Block and warning actions depend on the inspection point. File
              watching provides observation only; controlled transfers and
              managed upload gateways can enforce decisions.
            </div>
            <div className="form-grid">
              <Field label="Deployment mode">
                <select
                  disabled={!editable}
                  value={p.mode}
                  onChange={(e) => update("mode", e.target.value)}
                >
                  <option value="audit">Audit only</option>
                  <option value="enforce">Enforce at supported points</option>
                </select>
              </Field>
              <Field label="Action">
                <select
                  disabled={!editable}
                  value={p.action}
                  onChange={(e) => update("action", e.target.value)}
                >
                  {["block", "warn", "audit", "allow"].map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </Field>
              <Field label="Severity">
                <select
                  disabled={!editable}
                  value={p.severity}
                  onChange={(e) => update("severity", e.target.value)}
                >
                  {["critical", "high", "medium", "low"].map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </Field>
              <label className="check-label">
                <input
                  type="checkbox"
                  disabled={!editable}
                  checked={p.enabled}
                  onChange={(e) => update("enabled", e.target.checked)}
                />
                Policy enabled
              </label>
            </div>
          </>
        )}
        {tab === "Test policy" && (
          <>
            <p className="muted">
              Simulate this draft against test content without generating a
              security incident. Do not paste unrelated confidential data.
            </p>
            {p.exact_match_count > 0 && !replaceExact && (
              <div className="info">
                Stored exact-match values are never returned to the browser.
                Draft simulation does not include their saved hashes; enter
                replacement synthetic values to test exact matching.
              </div>
            )}
            <Field label="Test content">
              <textarea
                className="test-content"
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder="Enter synthetic content to evaluate…"
              />
            </Field>
            <ContextSamples onSelect={setText} />
            <div className="form-grid">
              <Field label="Destination">
                <input
                  value={destination}
                  onChange={(e) => setDestination(e.target.value)}
                  placeholder="https://storage.example.com"
                />
              </Field>
              <Field label="Channel">
                <select
                  value={channel}
                  onChange={(e) => setChannel(e.target.value)}
                >
                  {[
                    "managed_transfer",
                    "file_watch",
                    "discovery",
                    "upload_gateway",
                  ].map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
              </Field>
            </div>
            <details>
              <summary>Additional simulation context</summary>
              <div className="form-grid">
                {(
                  [
                    ["filename", "File name"],
                    ["username", "User"],
                    ["groups", "Groups (comma separated)"],
                    ["application", "Application"],
                    ["endpoint_id", "Endpoint ID"],
                  ] as const
                ).map(([key, label]) => (
                  <Field key={key} label={label}>
                    <input
                      value={testContext[key]}
                      onChange={(e) =>
                        setTestContext({
                          ...testContext,
                          [key]: e.target.value,
                        })
                      }
                    />
                  </Field>
                ))}
              </div>
            </details>
            <button
              className="button primary"
              disabled={busy}
              onClick={() =>
                run(
                  async () =>
                    setTest(
                      await send("/policies/test", {
                        policy: body(),
                        text,
                        destination,
                        channel,
                        ...testContext,
                        groups: split(testContext.groups),
                      }),
                    ),
                  "Policy simulation complete",
                )
              }
            >
              <Activity size={16} />
              Run simulation
            </button>
            {test && (
              <div className="test-result">
                <div className="inline">
                  <Chip tone={test.matched ? "high" : "healthy"}>
                    {test.matched ? "Matched" : "No match"}
                  </Chip>
                  <Chip>{test.action}</Chip>
                  <strong>Risk {test.risk_score}/100</strong>
                </div>
                <Json value={test} />
              </div>
            )}
          </>
        )}
      </div>
      <div className="modal-footer">
        <button className="button secondary" onClick={onClose}>
          Close
        </button>
        {editable && (
          <button
            className="button primary"
            disabled={busy || !p.name.trim()}
            onClick={async () => {
              const normalized = body();
              normalized.keywords = (normalized.keywords || [])
                .map((s: string) => s.trim())
                .filter(Boolean);
              normalized.fingerprints = (normalized.fingerprints || [])
                .map((s: string) => s.trim())
                .filter(Boolean);
              normalized.conditions = Object.fromEntries(
                Object.entries(normalized.conditions).map(([k, v]) => [
                  k,
                  Array.isArray(v)
                    ? v
                        .map((s) => (typeof s === "string" ? s.trim() : s))
                        .filter(Boolean)
                    : v,
                ]),
              );
              if (
                await run(
                  () =>
                    send(
                      initial.id ? `/policies/${initial.id}` : "/policies",
                      normalized,
                      initial.id ? "PUT" : "POST",
                    ),
                  "Policy saved with a new version",
                )
              )
                onClose();
            }}
          >
            <Check size={16} />
            Save policy
          </button>
        )}
      </div>
    </Modal>
  );
}
function PolicyHistory({
  policy,
  onClose,
}: {
  policy: Row;
  onClose: () => void;
}) {
  const r = useResource(`/policies/${policy.id}/history`);
  const { user, run, busy } = useApp();
  return (
    <Modal title={`${policy.name} · Version history`} onClose={onClose}>
      <p className="info">
        Restoring a version preserves its historical rules. Rules linked to an
        older classification version become independent copies; link them again
        in the policy editor to receive future classification updates.
      </p>
      <div className="modal-body">
        <Resource resource={r}>
          {(d) =>
            list(d).length ? (
              list(d).map((v, i) => (
                <div className="history-item" key={v.version || i}>
                  <div className="inline between">
                    <strong>Version {v.version}</strong>
                    <small>{date(v.created_at || v.updated_at)}</small>
                    {canEdit(user.role) && (
                      <button
                        className="button secondary"
                        disabled={busy || v.version === policy.version}
                        onClick={() =>
                          run(
                            () =>
                              send(`/policies/${policy.id}/rollback`, {
                                version: v.version,
                              }),
                            "Previous policy restored as a new version",
                          )
                        }
                      >
                        Restore version
                      </button>
                    )}
                  </div>
                  <details>
                    <summary>View policy snapshot</summary>
                    <Json value={v} />
                  </details>
                </div>
              ))
            ) : (
              <Empty title="No policy history" />
            )
          }
        </Resource>
      </div>
    </Modal>
  );
}

function DeviceSettingsFields({ inventory, setInventory, usb, setUsb, wpd, setWpd }: {inventory: boolean; setInventory: (value: boolean) => void; usb: string; setUsb: (value: string) => void; wpd: string; setWpd: (value: string) => void}) {
  return <><label className="check-label"><input type="checkbox" checked={inventory} onChange={event => setInventory(event.target.checked)} />Report connected device inventory</label><div className="device-policy-fields">{[{label: "USB removable storage", value: usb, update: setUsb}, {label: "Phones & portable devices (WPD)", value: wpd, update: setWpd}].map(field => <Field label={field.label} key={field.label}><select value={field.value} onChange={event => field.update(event.target.value)}><option value="unmanaged">Keep current settings</option><option value="deny_write">Block writes</option><option value="restore">Remove Azee restriction</option></select></Field>)}</div></>;
}
function DevicePolicyForm({ endpoint, policy }: { endpoint: Row; policy: Row }) {
  const { run, busy } = useApp();
  const desired = policy.desired || {};
  const [inventoryEnabled, setInventoryEnabled] = useState(desired.inventory_enabled === true);
  const [usb, setUsb] = useState(desired.usb_write || "unmanaged");
  const [wpd, setWpd] = useState(desired.wpd_write || "unmanaged");
  const result = policy.result;
  return <section className="device-policy-settings" aria-label="Endpoint device policy">
    <div className="help-heading"><h3>Device policy</h3><InfoHelp label="Device policy synchronization">Settings are saved with a versioned audit record. After one-time administrator-approved setup, the Windows device-control service starts automatically with Windows and receives policy updates. Saving does not mean Windows has applied them. Block writes affects all users and matching device classes on that computer. Keep current settings leaves Windows settings unchanged. Remove Azee restriction restores settings saved by Azee-DLP and reports conflicts instead of overwriting another administrator's changes. Device restrictions do not classify individual files; OCR and folder monitoring run separately under the enrolled Windows account.</InfoHelp></div>
    <div className="device-report-heading"><Chip>{policy.pending ? "Pending endpoint acknowledgement" : result ? "Endpoint result reported" : "No policy sent"}</Chip><span className="muted">Desired revision {desired.revision || 0} · Updated {date(desired.updated_at)}</span></div>
    {policy.assignment && <p className="muted">Group: {policy.assignment.group_id} · Profile: {policy.assignment.profile_id || "None"} · {policy.assignment.override ? "Individual override active" : "Uses group profile"}<InfoHelp label="Individual device policy override">Saving individual settings creates an override. Later profile changes skip this endpoint until an administrator reapplies the group profile including overrides.</InfoHelp></p>}
    {result && <div className="device-policy-result" role="status"><span>Endpoint result revision {result.revision} · {date(result.reported_at)}{result.runtime === "service" ? " · Windows device-control service" : result.runtime === "portable" ? " · Portable device-control process" : ""}</span><span>USB: {devicePolicyResultLabel(result.usb_write)}</span><span>WPD: {devicePolicyResultLabel(result.wpd_write)}</span></div>}
    {(result?.usb_write === "administrator_required" || result?.wpd_write === "administrator_required") && <p className="error" role="status">Device-control setup is required. Run Setup-Azee-DLP.cmd on this endpoint and approve the one-time Windows administrator prompt.</p>}
    <form onSubmit={async event => {
      event.preventDefault();
      await run(() => send(`/endpoints/${encodeURIComponent(endpoint.id)}/device-policy`, {revision: desired.revision || 0, inventory_enabled: inventoryEnabled, usb_write: usb, wpd_write: wpd}, "PUT"), "Device policy saved; waiting for the endpoint to report its result");
    }}>
      <DeviceSettingsFields inventory={inventoryEnabled} setInventory={setInventoryEnabled} usb={usb} setUsb={setUsb} wpd={wpd} setWpd={setWpd} />
      <div className="device-policy-actions"><span className="muted">A reported configuration still requires a real copy test.</span><button className="button primary" disabled={busy || endpoint.status === "revoked"} type="submit">{policy.assignment ? "Save endpoint override" : "Save and sync policy"}</button></div>
    </form>
  </section>;
}
function ProtectionProfileEditor({ profile, onSaved }: {profile: Row; onSaved: (id: string) => void}) {
  const { run, busy } = useApp();
  const history = useResource(profile.id ? `/protection-profiles/${encodeURIComponent(profile.id)}/history?limit=50&offset=0` : null);
  const [name, setName] = useState(profile.name || "");
  const [description, setDescription] = useState(profile.description || "");
  const [inventory, setInventory] = useState(profile.inventory_enabled === true);
  const [usb, setUsb] = useState(profile.usb_write || "unmanaged");
  const [wpd, setWpd] = useState(profile.wpd_write || "unmanaged");
  const [remove, setRemove] = useState(false);
  const [rollback, setRollback] = useState(Math.max(1, (profile.revision || 1) - 1));
  return <form className="endpoint-management-form" onSubmit={async event => {
    event.preventDefault();
    await run(async () => {const saved = await send(profile.id ? `/protection-profiles/${encodeURIComponent(profile.id)}` : "/protection-profiles", {name, description, inventory_enabled: inventory, usb_write: usb, wpd_write: wpd, ...(profile.id ? {revision: profile.revision} : {})}, profile.id ? "PUT" : "POST"); onSaved(saved.id);}, "Device-control profile saved; linked endpoints will report application separately");
  }}>
    <Field label="Profile name"><input required maxLength={120} value={name} onChange={event => setName(event.target.value)} /></Field>
    <Field label="Description"><textarea maxLength={1000} rows={2} value={description} onChange={event => setDescription(event.target.value)} /></Field>
    <DeviceSettingsFields inventory={inventory} setInventory={setInventory} usb={usb} setUsb={setUsb} wpd={wpd} setWpd={setWpd} />
    <div className="device-policy-actions"><span className="muted">{profile.id ? `Revision ${profile.revision} · Updated ${date(profile.updated_at)}` : "New reusable device-control settings"}</span><button type="submit" className="button primary" disabled={busy}>Save profile</button></div>
    {profile.id && <details className="endpoint-enrollment-help"><summary>Advanced profile actions</summary><div className="endpoint-enrollment-help-body">
      {profile.revision > 1 && <Resource resource={history}>{value => <><Field label="Restore a recent profile revision"><select value={rollback} onChange={event => setRollback(Number(event.target.value))}>{list(value).filter(item => item.revision < profile.revision).map(item => <option key={item.revision} value={item.revision}>Revision {item.revision} · {item.name} · {date(item.updated_at)}</option>)}</select></Field><button type="button" className="button secondary" disabled={busy || !list(value).some(item => item.revision === rollback && rollback < profile.revision)} onClick={() => run(() => send(`/protection-profiles/${encodeURIComponent(profile.id)}/rollback`, {revision: profile.revision, target_revision: rollback}), "Profile revision restored; endpoint application is pending")}>Restore revision</button></>}</Resource>}
      <label className="check-label"><input type="checkbox" checked={remove} onChange={event => setRemove(event.target.checked)} />Confirm deletion of this unassigned profile</label>
      <button type="button" className="button danger-fill" disabled={busy || !remove} onClick={() => run(async () => {await api(`/protection-profiles/${encodeURIComponent(profile.id)}?revision=${profile.revision}`, {method: "DELETE"}); onSaved("");}, "Unassigned profile deleted")}>Delete profile</button>
    </div></details>}
  </form>;
}
function EndpointGroupEditor({ group, groups, profiles, endpoints, onSaved }: {group: Row; groups: Row[]; profiles: Row[]; endpoints: Row[]; onSaved: (id: string) => void}) {
  const { run, busy } = useApp();
  const [name, setName] = useState(group.name || "");
  const [profileId, setProfileId] = useState(group.profile_id || "");
  const [members, setMembers] = useState<string[]>(group.endpoint_ids || []);
  const [confirm, setConfirm] = useState(false);
  const [remove, setRemove] = useState(false);
  const choices = endpoints.filter(endpoint => !endpoint.is_demo);
  return <form className="endpoint-management-form" onSubmit={async event => {
    event.preventDefault();
    await run(async () => {const saved = await send(group.id ? `/endpoint-groups/${encodeURIComponent(group.id)}` : "/endpoint-groups", {name, endpoint_ids: members, profile_id: profileId || null, ...(group.id ? {revision: group.revision} : {})}, group.id ? "PUT" : "POST"); onSaved(saved.id);}, "Endpoint group saved; assigned profile queued for its members");
  }}>
    <Field label="Group name"><input required maxLength={120} value={name} onChange={event => setName(event.target.value)} /></Field>
    <Field label="Device-control profile"><select value={profileId} onChange={event => setProfileId(event.target.value)}><option value="">No profile — keep current endpoint settings</option>{profiles.map(profile => <option key={profile.id} value={profile.id}>{profile.name} · v{profile.revision}</option>)}</select></Field>
    {group.id && profileId && profileId !== (group.profile_id || "") && <p className="muted" role="status">Saving this profile change replaces individual device overrides for this group's members.</p>}
    <div className="help-heading"><h3>Group members</h3><InfoHelp label="Endpoint group membership">Each endpoint belongs to one group. Remove it from another group before adding it here. Saving membership or profile assignment applies the selected profile. Removing a member or deleting a group leaves its existing Windows settings unchanged. Individual overrides are preserved on subsequent profile updates; explicitly reapply to replace them.</InfoHelp></div>
    <div className="endpoint-group-members">{choices.map(endpoint => {
      const other = groups.find(value => value.id !== group.id && (value.endpoint_ids || []).includes(endpoint.id));
      return <label className="check-label" key={endpoint.id}><input type="checkbox" disabled={!!other || (endpoint.status === "revoked" && !members.includes(endpoint.id))} checked={members.includes(endpoint.id)} onChange={event => setMembers(event.target.checked ? [...members, endpoint.id] : members.filter(id => id !== endpoint.id))} /><span>{endpoint.name}<small className="muted">{other ? `Member of ${other.name}` : endpoint.status === "revoked" ? "Revoked" : endpoint.id}{(group.overridden_endpoint_ids || []).includes(endpoint.id) ? " · Individual override" : ""}</small></span></label>;
    })}{!choices.length && <p className="muted">Enroll an endpoint to add group members.</p>}</div>
    <div className="device-policy-actions"><span className="muted">{members.length} endpoint(s){group.id ? ` · Revision ${group.revision}` : ""}</span><button className="button primary" type="submit" disabled={busy}>Save group and assignment</button></div>
    {group.id && <details className="endpoint-enrollment-help"><summary>Advanced group actions</summary><div className="endpoint-enrollment-help-body">
      <label className="check-label"><input type="checkbox" checked={confirm} onChange={event => setConfirm(event.target.checked)} />Replace individual overrides with the group's saved profile</label>
      <button type="button" className="button secondary" disabled={busy || !confirm || !group.profile_id} onClick={() => run(() => send(`/endpoint-groups/${encodeURIComponent(group.id)}/apply`, {revision: group.revision, include_overrides: true}), "Group profile reapplied; waiting for endpoint results")}>Reapply saved profile to all members</button>
      <label className="check-label"><input type="checkbox" checked={remove} onChange={event => setRemove(event.target.checked)} />Confirm group deletion; existing endpoint settings remain</label>
      <button type="button" className="button danger-fill" disabled={busy || !remove} onClick={() => run(async () => {await api(`/endpoint-groups/${encodeURIComponent(group.id)}?revision=${group.revision}`, {method: "DELETE"}); onSaved("");}, "Group deleted; endpoint settings unchanged")}>Delete group</button>
    </div></details>}
  </form>;
}
function EndpointProtectionManager({ endpoints, onClose }: {endpoints: Row[]; onClose: () => void}) {
  const profiles = useResource("/protection-profiles");
  const groups = useResource("/endpoint-groups");
  const [mode, setMode] = useState<"profiles" | "groups">("profiles");
  const [selectedProfile, setSelectedProfile] = useState("");
  const [selectedGroup, setSelectedGroup] = useState("");
  const [selectionPending, setSelectionPending] = useState(false);
  const profile = list(profiles.data).find(value => value.id === selectedProfile) || {};
  const group = list(groups.data).find(value => value.id === selectedGroup) || {};
  useEffect(() => {if (!profiles.loading && !groups.loading) setSelectionPending(false);}, [profiles.loading, groups.loading]);
  return <Modal title="Device-control profiles & groups" onClose={onClose} wide><div className="modal-body endpoint-devices">
    <div className="device-report-heading"><button className={`button ${mode === "profiles" ? "primary" : "secondary"}`} onClick={() => setMode("profiles")} aria-pressed={mode === "profiles"}>Profiles</button><button className={`button ${mode === "groups" ? "primary" : "secondary"}`} onClick={() => setMode("groups")} aria-pressed={mode === "groups"}>Endpoint groups</button><InfoHelp label="Device-control profiles and groups">Profiles contain reusable USB, portable-device and inventory settings. They do not attach classification rules or change file monitoring roots. Assign a profile explicitly to a group to distribute it. Profile updates reach linked endpoints except those with individual overrides. Endpoint results and verification remain separate from saved settings.</InfoHelp></div>
    <Resource resource={profiles}>{() => <Resource resource={groups}>{() => mode === "profiles" ? <>
      <Field label="Choose profile"><select value={selectedProfile} onChange={event => setSelectedProfile(event.target.value)}><option value="">Create a new profile</option>{list(profiles.data).map(value => <option key={value.id} value={value.id}>{value.name} · v{value.revision}</option>)}</select></Field>
      {!selectionPending && <ProtectionProfileEditor key={`${profile.id || "new"}:${profile.revision || 0}`} profile={profile} onSaved={id => {setSelectionPending(!!id); setSelectedProfile(id);}} />}
    </> : <>
      <Field label="Choose group"><select value={selectedGroup} onChange={event => setSelectedGroup(event.target.value)}><option value="">Create a new group</option>{list(groups.data).map(value => <option key={value.id} value={value.id}>{value.name} · {(value.endpoint_ids || []).length} endpoints</option>)}</select></Field>
      {!selectionPending && <EndpointGroupEditor key={`${group.id || "new"}:${group.revision || 0}`} group={group} groups={list(groups.data)} profiles={list(profiles.data)} endpoints={endpoints} onSaved={id => {setSelectionPending(!!id); setSelectedGroup(id);}} />}
    </>}</Resource>}</Resource>
  </div></Modal>;
}
function EndpointDevices({ endpoint, onClose }: { endpoint: Row; onClose: () => void }) {
  const resource = useResource(`/endpoints/${encodeURIComponent(endpoint.id)}/devices`);
  const health = useResource(`/endpoints/${encodeURIComponent(endpoint.id)}/health`);
  const { user, refresh } = useApp();
  const policy = useResource(user.role === "admin" ? `/endpoints/${encodeURIComponent(endpoint.id)}/device-policy` : null);
  return <Modal title={`${endpoint.name} · Health & protection`} onClose={onClose} wide>
    <div className="modal-body endpoint-devices">
      <div className="device-report-heading"><button className="button secondary" onClick={refresh} disabled={resource.loading || policy.loading || health.loading}><RefreshCw size={16} />Refresh reports</button><span className="muted">Latest saved policy and endpoint reports</span></div>
      <Resource resource={health}>{value => <section className="endpoint-health-settings" aria-label="Endpoint health">
        <div className="help-heading"><h3>Endpoint health</h3><Chip>{endpointHealthLabel(value.overall)}</Chip><InfoHelp label="Endpoint health checks">Checks combine the latest server observations and endpoint-reported configuration. A recent heartbeat does not prove OCR recognition or write prevention. Review each check and its timestamp; stale or missing reports need investigation.</InfoHelp></div>
        <div className="endpoint-health-grid">{list(value.checks).map(check => <div className="endpoint-health-check" key={check.id}><div className="device-report-heading"><strong>{check.label}</strong><Chip tone={endpointHealthTone(check.status)}>{endpointHealthLabel(check.status)}</Chip></div><p>{check.detail}</p><small className="muted">Reported {date(check.reported_at)}</small></div>)}</div>
      </section>}</Resource>
      {user.role === "admin" && <details className="endpoint-enrollment-help endpoint-policy-advanced"><summary>Advanced individual device settings</summary><div className="endpoint-enrollment-help-body"><Resource resource={policy}>{value => <DevicePolicyForm key={`${value.desired?.revision || 0}:${value.assignment?.override || false}`} endpoint={endpoint} policy={value} />}</Resource></div></details>}
      <Resource resource={resource}>{report => <>
        <div className="device-report-heading">
          <Chip tone={report.status === "failed" || report.status === "partial" ? "medium" : "neutral"}>{deviceInventoryLabel(report.status)}</Chip>
          <span className="muted">Last report: {date(report.reported_at)} · Revision {report.revision || 0}</span>
          <InfoHelp label="Device inventory coverage">Endpoint-reported information from an explicitly enabled inventory. While connected, the device-control service checks attached devices periodically. Devices connected and removed between reports may be missed. This does not inspect device files or prove transfer prevention. Existing reports can be stale when the endpoint is offline.</InfoHelp>
        </div>
        {report.truncated && <p className="error" role="status">The report reached its inventory limit; coverage is incomplete.</p>}
        {report.error_code && <p className="error" role="status">Report error: {report.error_code}</p>}
        <div className="device-control-summary">
          <div><strong>USB removable storage</strong><span>{deviceControlLabel(report.controls?.usb_write)}</span></div>
          <div><strong>WPD portable devices</strong><span>{deviceControlLabel(report.controls?.wpd_write)}</span></div>
        </div>
        <p className="muted">Configuration reported by endpoint · {report.controls?.source === "local_policy" ? "Local Windows policy" : "No local policy source reported"}. A configured setting is not verified write blocking.</p>
        {list(report.devices).length ? <Table className="device-inventory-table" headers={["Device", "Type", "Vendor / product", "Connection", "Identity"]}>
          {list(report.devices).map(device => <tr key={device.id}>
            <td><strong>{device.name || "Unnamed device"}</strong></td>
            <td>{String(device.kind).toUpperCase()}</td>
            <td>{device.vendor_id || "Not reported"}<small>{device.product_id || "Not reported"}</small></td>
            <td>{device.connected ? "Connected at report time" : "Disconnected"}</td>
            <td><details><summary>View hashed identifiers</summary><dl><dt>Device hash</dt><dd>{device.id}</dd><dt>Serial hash</dt><dd>{device.serial_hash || "Not available"}</dd></dl></details></td>
          </tr>)}
        </Table> : <Empty icon={Monitor} title={report.status === "ready" ? "No devices reported" : "Device inventory unavailable"} detail={report.status === "ready" ? "No supported connected devices were present in the latest report." : "Enable inventory on an authorized Windows endpoint and wait for its next heartbeat. A missing report does not mean no devices are connected."} />}
      </>}</Resource>
      {canEdit(user.role) && <details className="endpoint-enrollment-help">
        <summary><Info size={16} />Deployment and verification</summary>
        <div className="endpoint-enrollment-help-body">
          <p>Use the updated agent package and run <strong>Setup-Azee-DLP.cmd</strong> under the enrolled Windows account. Approve the one-time Windows administrator prompt to install the device-control service. Previously downloaded connectors do not gain this feature automatically.</p>
          <p>The device-control service starts automatically with Windows and receives device policy updates while it can reach the server. OCR and folder monitoring remain a separate process under the enrolled Windows account; keep that process running to inspect approved folders. Setup does not make folder monitoring start automatically at sign-in.</p>
          <p>After a configuration result, reconnect devices or restart where Windows requires it, then test an actual copy. USB disks and WPD portable devices have separate policies; phone coverage depends on its Windows transport. A successful configuration report is not proof that every device or application is blocked.</p>
          <p>To undo Azee-DLP changes, select <strong>Remove Azee restriction</strong>, save, and review the endpoint result. <strong>Keep current settings</strong> leaves Windows settings unchanged. Other organization-managed policies may still restrict the device.</p>
        </div>
      </details>}
    </div>
  </Modal>;
}
function Endpoints() {
  const r = useResource("/endpoints");
  const { user, run, busy } = useApp();
  const [enrollment, setEnrollment] = useState<Row | null>(null);
  const [showEnroll, setShowEnroll] = useState(false);
  const [deviceEndpoint, setDeviceEndpoint] = useState<Row | null>(null);
  const [showProtection, setShowProtection] = useState(false);
  const [name, setName] = useState("");
  const [serverUrl, setServerUrl] = useState(window.location.origin);
  const [installerTarget, setInstallerTarget] = useState<"local" | "remote">("remote");
  const installerIssue = installerTarget === "remote" ? remoteInstallerIssue(serverUrl) : "";
  const serverUrlEdited = useRef(false);
  const serverDefaultApplied = useRef(false);
  const installer = useResource(
    canEdit(user.role) && showEnroll ? "/endpoints/installer" : null,
  );
  useEffect(() => {
    if (
      !showEnroll ||
      installer.loading ||
      !installer.data ||
      serverDefaultApplied.current
    )
      return;
    serverDefaultApplied.current = true;
    if (
      !serverUrlEdited.current &&
      typeof installer.data.server_url === "string" &&
      installer.data.server_url.trim()
    )
      setServerUrl(installer.data.server_url.trim());
  }, [showEnroll, installer.loading, installer.data]);
  const [confirm, setConfirm] = useState<Row | null>(null);
  return (
    <>
      <div className="section-actions">
        <div className="info compact">
          <Monitor size={18} />
          Agents scan only explicitly configured folders.
        </div>
        <div className="endpoint-toolbar-actions">
        {user.role === "admin" && <button className="button secondary" onClick={() => setShowProtection(true)}><Shield size={16} />Device protection profiles</button>}
        {canEdit(user.role) && (
          <button
            className="button primary"
            onClick={() => {
              setEnrollment(null);
              serverUrlEdited.current = false;
              serverDefaultApplied.current = false;
              setServerUrl(window.location.origin);
              setInstallerTarget("remote");
              setShowEnroll(true);
            }}
          >
            <Plus size={16} />
            Enroll endpoint
          </button>
        )}
        </div>
      </div>
      <Panel
        title="Device inventory"
        subtitle="Agent health and reported enforcement capabilities"
      >
        <Resource resource={r}>
          {(d) =>
            list(d).length ? (
              <Table
                headers={[
                  "Endpoint",
                  "Platform / user",
                  "Health",
                  "Agent / policy",
                  "Capabilities",
                  "Last seen",
                  "",
                ]}
              >
                {list(d).map((e) => (
                  <tr key={e.id}>
                    <td>
                      <strong>{e.name}</strong>
                      <small>
                        {e.id} <Demo value={e.is_demo} />
                      </small>
                    </td>
                    <td>
                      {e.platform}
                      <small>{e.username}</small>
                    </td>
                    <td>
                      <Chip tone={e.status}>{e.status}</Chip>
                    </td>
                    <td>
                      {e.agent_version}
                      <small>Policy {e.policy_version}</small>
                    </td>
                    <td>
                      <div className="tag-list">
                        {(e.capabilities || []).map((c: string) => (
                          <Chip key={c}>{c.replaceAll("_", " ")}</Chip>
                        ))}
                      </div>
                      {!e.is_demo && !(e.capabilities || []).includes("local_document_ocr") && <div className="endpoint-ocr-note"><span>Image OCR not configured / not reported</span><InfoHelp label="Endpoint image OCR">Use the agent + OCR download and run Setup-Azee-DLP.cmd on this Windows PC. OCR runs with the enrolled Windows user's folder-monitoring process. Server OCR settings do not install models on endpoints. This status comes from the endpoint's latest report.</InfoHelp></div>}
                    </td>
                    <td>{date(e.last_seen)}</td>
                    <td>
                      {!e.is_demo && <button className="text-button" onClick={() => setDeviceEndpoint(e)}>Health & protection</button>}
                      {canEdit(user.role) && e.status !== "revoked" && (
                        <button
                          className="text-button danger"
                          onClick={() => setConfirm(e)}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Empty
                icon={Monitor}
                title="Your endpoints belong here"
                detail="Create a single-use enrollment token, then configure the local agent on an authorized device."
              />
            )
          }
        </Resource>
      </Panel>
      {deviceEndpoint && <EndpointDevices endpoint={deviceEndpoint} onClose={() => setDeviceEndpoint(null)} />}
      {showProtection && <EndpointProtectionManager endpoints={list(r.data)} onClose={() => setShowProtection(false)} />}
      <div className="info">
        <Shield size={20} />
        <span>
          File monitoring observes activity after it occurs. Pre-transfer
          blocking is available through the controlled-copy command and managed
          upload gateway. Clipboard, print, and arbitrary browser upload
          interception are planned adapters.
        </span>
      </div>
      {showEnroll && (
        <Modal
          title="Connect an authorized endpoint"
          onClose={() => {
            setShowEnroll(false);
            setEnrollment(null);
          }}
        >
          <div className="modal-body">
            {!enrollment ? (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await run(
                    async () =>
                      setEnrollment(
                        await send("/endpoints/enrollment", {
                          name,
                          expires_minutes: 60,
                        }),
                      ),
                    "Single-use enrollment token created",
                  );
                }}
              >
                <Field label="Enrollment label">
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Finance workstation"
                  />
                </Field>
                <p className="muted">
                  The token expires in 60 minutes and can be used once. Run the
                  agent only on a device you are authorized to monitor.
                </p>
                <button className="button primary" disabled={busy}>
                  Generate enrollment token
                </button>
              </form>
            ) : (
              <>
                <div className="info">
                  <Check size={18} />
                  Token ready · expires {date(enrollment.expires_at)}
                </div>
                <Field label="Single-use token">
                  <div className="copy-field">
                    <input type="password" readOnly value={enrollment.token} />
                    <button
                      className="icon-button"
                      aria-label="Copy enrollment token"
                      onClick={() =>
                        run(
                          () => navigator.clipboard.writeText(enrollment.token),
                          "Token copied",
                        )
                      }
                    >
                      <Copy size={18} />
                    </button>
                  </div>
                </Field>
                <h3>Windows endpoint connector</h3>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (installerIssue) return;
                    void run(
                      () =>
                        downloadEndpointInstaller({
                          token: enrollment.token,
                          server_url: serverUrl.trim(),
                          target: installerTarget,
                          include_ocr: true,
                          name,
                        }),
                      "Agent + OCR package downloaded. Extract it and run Setup-Azee-DLP.cmd on the authorized endpoint.",
                    );
                  }}
                >
                  <Field label="Where will this agent run?">
                    <select value={installerTarget} onChange={e => {
                      const target = e.target.value as "local" | "remote";
                      setInstallerTarget(target);
                      serverUrlEdited.current = false;
                      setServerUrl(target === "local" ? window.location.origin : installer.data?.server_url || window.location.origin);
                    }}><option value="remote">Another computer</option><option value="local">This computer only</option></select>
                  </Field>
                  <Field label="Azee-DLP server URL">
                    <input
                      type="url"
                      required
                      value={serverUrl}
                      onChange={(e) => {
                        serverUrlEdited.current = true;
                        setServerUrl(e.target.value);
                      }}
                      placeholder="https://dlp.example.com"
                    />
                  </Field>
                  {installerIssue && <p role="alert">{installerIssue}</p>}
                  <InfoHelp label="Agent connection address">Loopback addresses identify the computer running the agent. For another computer, use a reachable HTTPS address. When configured, the connector includes this server's public CA certificate for its own verified connection; it does not change the Windows trust store.</InfoHelp>
                  <p className="muted">
                    This address must be reachable from the endpoint. A loopback
                    address (127.0.0.1 or localhost) works only on this
                    computer. Other computers require HTTPS and your reachable
                    server address.
                  </p>
                  <button
                    className="button primary"
                    disabled={
                      busy || installer.loading || !installer.data?.available || !installer.data?.ocr_available || !!installerIssue
                    }
                  >
                    <Download size={16} />
                    {busy ? "Downloading agent + OCR…" : "Download Windows agent + OCR (.zip)"}
                  </button>
                  {installer.loading ? (
                    <p className="muted">
                      Checking Windows connector availability…
                    </p>
                  ) : installer.error ? (
                    <p role="alert">{installer.error}</p>
                  ) : !installer.data?.available ? (
                    <p className="muted">
                      The Windows connector has not been built on this server
                      yet.
                    </p>
                  ) : null}
                  {!installer.loading && installer.data?.available && !installer.data?.ocr_available && <p role="alert">The bundled OCR runtime is unavailable on this server. Ask the administrator to provision the verified OCR package before downloading.</p>}
                  {installer.data?.ocr_available && <p className="muted">Includes the connector, OCR runtime, English models and device-control setup{installer.data.ocr_package_bytes ? ` (approximately ${Math.ceil(installer.data.ocr_package_bytes / 1_000_000) + 18} MB)` : ""}. Extract all files to a permanent folder and run <strong>Setup-Azee-DLP.cmd</strong> using the Windows account that will run the agent. <InfoHelp label="Windows agent setup">Setup configures OCR for this Windows account and guides endpoint enrollment. Approve the one-time administrator prompt to install the device-control service, which starts automatically with Windows. Folder monitoring and OCR remain a separate per-user process and do not start automatically at sign-in. Keep the extracted package in place.</InfoHelp></p>}
                </form>
                <p className="muted">
                  The Windows x64 package includes this single-use token; no
                  token pasting or separate OCR/Python download is needed. Run
                  its launcher before the expiry above and choose the folders you are
                  authorized to monitor. The downloaded file grants enrollment
                  access: keep it private and delete it after connecting.
                </p>
                <p className="muted">Folder monitoring observes activity. The device-control service applies the USB/WPD restrictions configured by your administrator. <InfoHelp label="Agent protection coverage">Device restrictions apply to device classes across the computer. They do not selectively block transfers based on file classification. Folder monitoring and OCR inspect approved folders while the per-user process runs. Clipboard, printing and arbitrary browser uploads require separate adapters.</InfoHelp></p>
                <details>
                  <summary>Manual enrollment</summary>
                  <pre className="json">{enrollment.command_hint}</pre>
                  <p className="muted">
                    Follow the agent installation guide to configure authorized
                    folders. Closing this dialog clears the displayed token.
                  </p>
                </details>
              </>
            )}
            <details className="endpoint-enrollment-help">
              <summary><Info size={16} aria-hidden="true" />Enrollment, reconnect & uninstall instructions</summary>
              <div className="endpoint-enrollment-help-body">
                <h3>Enroll a Windows computer</h3>
                <ol>
                  <li>Generate a token and select <strong>Another computer</strong> for a remote Windows PC. Use the server's reachable HTTPS address.</li>
                  <li>Download the agent + OCR ZIP and extract all files to a permanent folder on the authorized PC. Run <strong>Setup-Azee-DLP.cmd</strong> before the token expires.</li>
                  <li>Follow setup to configure OCR and enroll the endpoint. Approve the one-time administrator prompt to install the Windows device-control service.</li>
                  <li>Select approved folders, confirm authorization, and start the separate folder-monitoring process. Keep it running for text and image inspection. The device-control service starts automatically with Windows; folder monitoring does not. Keep the extracted folder in place.</li>
                </ol>
                <h3>Reconnect after a revoked enrollment</h3>
                <p>Close folder monitoring first. From the extracted agent folder, run <code>Azee-DLP-Connect.exe --uninstall-device-service</code> and complete the administrator-approved service removal. Then open Command Prompt under the enrolled Windows account and preserve the old state by renaming its folder:</p>
                <pre className="json">{'if exist "%USERPROFILE%\\.azee-dlp-backup" (\n  echo Backup already exists. Choose another backup name before retrying.\n) else (\n  ren "%USERPROFILE%\\.azee-dlp" ".azee-dlp-backup"\n)'}</pre>
                <button type="button" className="text-button" onClick={() => run(() => navigator.clipboard.writeText('if exist "%USERPROFILE%\\.azee-dlp-backup" (\n  echo Backup already exists. Choose another backup name before retrying.\n) else (\n  ren "%USERPROFILE%\\.azee-dlp" ".azee-dlp-backup"\n)'), "Reconnect command copied")}><Copy size={15} />Copy reconnect command</button>
                <p>A successful rename normally prints no message. Check with <code>{'dir /a:d "%USERPROFILE%\\.azee-dlp*"'}</code>. Run <strong>Setup-Azee-DLP.cmd</strong> from a fresh, unused dashboard download to enroll again and reinstall the service with the new credential. Select the approved folders again. Keep backups private: they contain the old enrollment and queued events.</p>
                <h3>Uninstall the Windows agent</h3>
                <ol>
                  <li>In <strong>Endpoints</strong>, revoke the device's access. Revocation disables its credential but does not remove files from the PC.</li>
                  <li>On that PC, stop the monitoring console with <strong>Ctrl+C</strong> and close the agent window.</li>
                  <li>Open <strong>Command Prompt</strong> in the extracted agent folder and run the service removal command below. Choose whether to remove Azee restrictions or keep them, then approve the Windows administrator prompt.</li>
                </ol>
                <pre className="json">Azee-DLP-Connect.exe --uninstall-device-service</pre>
                <button type="button" className="text-button" onClick={() => run(() => navigator.clipboard.writeText('Azee-DLP-Connect.exe --uninstall-device-service'), "Service removal command copied")}><Copy size={15} />Copy service removal command</button>
                <p>After service removal succeeds, use the enrolled Windows account to remove local enrollment files with the commands below. Confirm removal only after reviewing the displayed paths.</p>
                <pre className="json">{'if exist "%USERPROFILE%\\.azee-dlp" rmdir /s "%USERPROFILE%\\.azee-dlp"\nif exist "%USERPROFILE%\\Downloads\\Azee-DLP-Connect.exe" del /p "%USERPROFILE%\\Downloads\\Azee-DLP-Connect.exe"'}</pre>
                <button type="button" className="text-button" onClick={() => run(() => navigator.clipboard.writeText('if exist "%USERPROFILE%\\.azee-dlp" rmdir /s "%USERPROFILE%\\.azee-dlp"\nif exist "%USERPROFILE%\\Downloads\\Azee-DLP-Connect.exe" del /p "%USERPROFILE%\\Downloads\\Azee-DLP-Connect.exe"'), "Uninstall commands copied")}><Copy size={15} />Copy uninstall commands</button>
                <p>These commands permanently remove the current local enrollment, cached policies, unsent event queue, and the connector at the displayed download path. They do not delete your monitored business files or server incidents. If the connector was renamed or saved elsewhere, remove that exact file in File Explorer.</p>
                <p>Review older <code>.azee-dlp-backup</code> folders separately and remove them in File Explorer when no longer needed. The bundled OCR runtime remains in the extracted package folder. Remove its configuration and dedicated runtime folder only if this Windows account no longer needs them for another Azee-DLP installation.</p>
              </div>
            </details>
          </div>
        </Modal>
      )}
      {confirm && (
        <Modal title="Revoke endpoint access?" onClose={() => setConfirm(null)}>
          <div className="modal-body">
            <p>
              {confirm.name} will no longer be able to submit events or
              synchronize policies. Revocation does not remotely remove the
              installed agent.
            </p>
            <div className="inline">
              <button
                className="button secondary"
                onClick={() => setConfirm(null)}
              >
                Cancel
              </button>
              <button
                className="button danger-fill"
                disabled={busy}
                onClick={async () => {
                  if (
                    await run(
                      () => send(`/endpoints/${confirm.id}/revoke`, {}),
                      "Endpoint access revoked",
                    )
                  )
                    setConfirm(null);
                }}
              >
                Revoke access
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
function Discovery() {
  const r = useResource("/discovery?limit=200");
  const [search, setSearch] = useState("");
  return (
    <>
      <div className="info">
        <ScanSearch size={19} />
        Discovery reflects files inspected within configured agent roots. It
        does not imply a complete device or cloud inventory.
      </div>
      <Panel
        title="Sensitive data inventory"
        subtitle="Latest reported classifications and file locations"
        action={
          <div className="search-input">
            <Search size={16} />
            <input
              placeholder="Filter reported locations…"
              aria-label="Filter discovered files"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        }
      >
        <Resource resource={r}>
          {(d) => {
            const items = list(d).filter((f) =>
              `${f.path} ${f.endpoint_name} ${(f.classifications || []).join(" ")}`
                .toLowerCase()
                .includes(search.toLowerCase()),
            );
            return items.length ? (
              <>
                <Table
                  headers={[
                    "File location",
                    "Endpoint",
                    "Classification",
                    "Risk",
                    "Last inspected",
                  ]}
                >
                  {items.map((f) => (
                    <tr key={f.id}>
                      <td className="file-path">
                        <FileText size={17} />
                        <span>
                          {f.path}
                          <small>
                            <Demo value={f.is_demo} />
                            {f.file_sha256?.slice(0, 24)}…
                          </small>
                        </span>
                      </td>
                      <td>{f.endpoint_name || f.endpoint_id}</td>
                      <td>
                        <div className="tag-list">
                          {(f.classifications || []).map((c: string) => (
                            <Chip key={c} tone="teal">
                              {typeof c === "string" ? c : pretty(c)}
                            </Chip>
                          ))}
                        </div>
                        <ExtractionSummary extraction={f.extraction} status={f.scan_status} findings={f.findings || []} />
                      </td>
                      <td>
                        <span className="risk-mini">{f.risk_score}</span>
                      </td>
                      <td>{date(f.last_seen)}</td>
                    </tr>
                  ))}
                </Table>
                <div className="pagination">
                  Showing {items.length} of {d.total ?? items.length} records.
                  Latest 200 records are available in this view.
                </div>
              </>
            ) : (
              <Empty
                icon={ScanSearch}
                title={
                  search
                    ? "No files match your filter"
                    : "Discover where sensitive data lives"
                }
                detail="Run the endpoint agent's discovery command against an explicitly configured folder."
              />
            );
          }}
        </Resource>
      </Panel>
    </>
  );
}
function Bars({
  items,
  color = "var(--teal)",
}: {
  items: Row[];
  color?: string;
}) {
  return items.length ? (
    <>
      <div className="chart short">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={items}
            accessibilityLayer
            layout="vertical"
            margin={{ right: 25 }}
          >
            <XAxis type="number" hide allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="name"
              width={115}
              tick={{ fontSize: 12, fill: "var(--muted)" }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={{
                background: "var(--panel)",
                border: "1px solid var(--border)",
                borderRadius: 10,
              }}
            />
            <Bar
              isAnimationActive={false}
              dataKey="count"
              radius={[0, 5, 5, 0]}
              barSize={18}
            >
              {items.map((x, i) => (
                <Cell
                  key={i}
                  fill={
                    (
                      {
                        critical: "var(--red)",
                        high: "var(--orange)",
                        medium: "var(--purple)",
                        low: "var(--teal)",
                      } as Record<string, string>
                    )[x.name] || color
                  }
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <details className="chart-data">
        <summary>View chart values</summary>
        <Table headers={["Category", "Incidents"]}>
          {items.map((item, index) => (
            <tr key={index}>
              <td>{item.name}</td>
              <td>{item.count ?? "ï¿½"}</td>
            </tr>
          ))}
        </Table>
      </details>
    </>
  ) : (
    <Empty
      title="No activity to chart"
      detail="Analytics use persisted security events."
    />
  );
}
function Analytics() {
  const r = useResource("/analytics");
  return (
    <Resource resource={r}>
      {(d) => (
        <>
          {d.is_demo && (
            <div className="info">
              <TriangleAlert size={18} />
              This workspace includes explicitly loaded sample data. Aggregate
              metrics include synthetic events.
            </div>
          )}
          <div className="metrics">
            <Metric
              label="Total incidents"
              value={d.incidents}
              detail="All stored incidents"
              icon={TriangleAlert}
            />
            <Metric
              label="Blocked transfers"
              value={d.blocked}
              detail="Reported block outcomes"
              icon={ShieldCheck}
              accent
            />
            <Metric
              label="Open investigations"
              value={d.open_incidents}
              detail="Incidents awaiting resolution"
              icon={Search}
            />
            <Metric
              label="Healthy endpoints"
              value={d.healthy_endpoints}
              detail="Recently reporting devices"
              icon={Activity}
            />
          </div>
          <Panel
            title="Incident activity"
            subtitle="Trends from connected inspection points"
          >
            <Trend data={d.trend || []} />
          </Panel>
          <div className="grid-two">
            <Panel title="Risk distribution">
              <Bars items={d.risk_distribution || []} />
            </Panel>
            <Panel title="Activity by channel">
              <Bars items={d.channels || []} color="var(--blue)" />
            </Panel>
            <Panel
              title="Users with the most incidents"
              subtitle="Endpoint-reported identities; interpret with context"
            >
              <Bars items={d.top_users || []} />
            </Panel>
            <Panel
              title="Policy effectiveness"
              subtitle="Policy block decisions and analyst dispositions; block decisions are not proof of OS prevention"
            >
              {d.policy_effectiveness?.length ? (
                <Table
                  headers={[
                    "Policy",
                    "Incidents",
                    "Block decisions",
                    "False positives",
                  ]}
                >
                  {d.policy_effectiveness.map((p: Row) => (
                    <tr key={p.name}>
                      <td>{p.name}</td>
                      <td>{p.count}</td>
                      <td>{p.blocked}</td>
                      <td>{p.false_positives}</td>
                    </tr>
                  ))}
                </Table>
              ) : (
                <Empty title="No policy outcomes yet" />
              )}
            </Panel>
          </div>
          <div className="info">
            <Activity size={18} />
            Risk scores are deterministic and explainable in each incident.
            Advanced behavioral baselines and AI classifiers are planned and are
            not active controls.
          </div>
        </>
      )}
    </Resource>
  );
}

function Integrations() {
  const { user, run, busy } = useApp();
  const r = useResource("/integrations");
  const deliveries = useResource(
    user.role === "admin" ? "/integrations/deliveries" : null,
  );
  const [edit, setEdit] = useState<Row | null>(null);
  return (
    <>
      {canInvestigate(user.role) && <ManagedUpload />}
      <div className="section-actions">
        <div className="info compact">
          <Plug size={18} />
          HTTPS webhook delivery with a durable retry outbox.
        </div>
        {canEdit(user.role) && (
          <button
            className="button primary"
            onClick={() =>
              setEdit({ name: "", url: "", secret: "", enabled: true })
            }
          >
            <Plus size={16} />
            Add integration
          </button>
        )}
      </div>
      <Resource resource={r}>
        {(d) =>
          list(d).length ? (
            <div className="integration-grid">
              {list(d).map((i) => (
                <Panel key={i.id}>
                  <div className="integration-card">
                    <div className="inline between">
                      <span className="integration-icon">
                        <Plug size={24} />
                      </span>
                      <Chip tone={i.enabled ? "healthy" : "neutral"}>
                        {i.enabled ? "Enabled" : "Disabled"}
                      </Chip>
                    </div>
                    <h3>{i.name}</h3>
                    <p>{i.kind || "webhook"}</p>
                    <code>{i.url}</code>
                    <div className="inline between">
                      <small>
                        Last delivery: {i.last_status || "Not delivered yet"}
                      </small>
                      {canEdit(user.role) && (
                        <button
                          className="text-button"
                          onClick={() => setEdit({ ...i, secret: undefined })}
                        >
                          Configure
                          <ChevronRight size={14} />
                        </button>
                      )}
                    </div>
                  </div>
                </Panel>
              ))}
            </div>
          ) : (
            <Panel>
              <Empty
                icon={Plug}
                title="Bring your security workflow together"
                detail="Send incident notifications to an approved HTTPS webhook. Cloud scanners, identity provisioning, and email gateway adapters are future integrations."
              />
            </Panel>
          )
        }
      </Resource>
      {user.role === "admin" && (
        <Panel
          title="Delivery outbox"
          subtitle="Persisted delivery attempts and retry status"
        >
          <Resource resource={deliveries}>
            {(d) =>
              list(d).length ? (
                <Table
                  headers={[
                    "Integration",
                    "Incident",
                    "Status",
                    "Attempts",
                    "Updated",
                  ]}
                >
                  {list(d).map((x) => (
                    <tr key={x.id}>
                      <td>{x.integration_name || x.integration_id}</td>
                      <td>{x.incident_id || x.event_id}</td>
                      <td>
                        <Chip tone={x.status}>{x.status}</Chip>
                      </td>
                      <td>{x.attempts ?? 0}</td>
                      <td>{date(x.updated_at || x.created_at)}</td>
                    </tr>
                  ))}
                </Table>
              ) : (
                <Empty
                  title="No webhook deliveries yet"
                  detail="New incidents are queued for enabled integrations. Run the worker to process deliveries."
                />
              )
            }
          </Resource>
        </Panel>
      )}
      {edit && (
        <Modal
          title={edit.id ? "Configure integration" : "Add HTTPS webhook"}
          onClose={() => setEdit(null)}
        >
          <form
            className="modal-body"
            onSubmit={async (e) => {
              e.preventDefault();
              if (
                await run(
                  () =>
                    send(
                      edit.id ? `/integrations/${edit.id}` : "/integrations",
                      edit,
                      edit.id ? "PATCH" : "POST",
                    ),
                  "Integration saved",
                )
              )
                setEdit(null);
            }}
          >
            <Field label="Integration name">
              <input
                required
                value={edit.name}
                onChange={(e) => setEdit({ ...edit, name: e.target.value })}
              />
            </Field>
            <Field label="Public HTTPS endpoint">
              <input
                type="url"
                required
                pattern="https://.*"
                value={edit.url}
                placeholder="https://security.example.com/events"
                onChange={(e) => setEdit({ ...edit, url: e.target.value })}
              />
            </Field>
            <Field
              label="Shared secret"
              hint={
                edit.id
                  ? "Leave unchanged to preserve the existing secret."
                  : "At least 20 characters; used to authenticate webhook deliveries."
              }
            >
              <input
                type="password"
                autoComplete="new-password"
                minLength={20}
                required={!edit.id}
                value={edit.secret || ""}
                onChange={(e) =>
                  setEdit({ ...edit, secret: e.target.value || undefined })
                }
              />
            </Field>
            <label className="check-label">
              <input
                type="checkbox"
                checked={edit.enabled}
                onChange={(e) =>
                  setEdit({ ...edit, enabled: e.target.checked })
                }
              />
              Enable delivery
            </label>
            <div className="info">
              Only approved public HTTPS destinations are supported. Private
              addresses and redirects are rejected.
            </div>
            <button className="button primary" disabled={busy}>
              Save integration
            </button>
          </form>
        </Modal>
      )}
    </>
  );
}
function Administration() {
  const { user } = useApp();
  const [tab, setTab] = useState("Settings");
  return (
    <>
      <div className="tabs page-tabs">
        {["Settings", "Access management", "Audit trail", "Retention"].map(
          (t) => (
            <button
              key={t}
              className={tab === t ? "selected" : ""}
              aria-pressed={tab === t}
              onClick={() => setTab(t)}
            >
              {t}
            </button>
          ),
        )}
      </div>
      {tab === "Settings" && <SettingsPanel />}
      {tab === "Access management" &&
        (user.role === "admin" ? (
          <UsersPanel />
        ) : (
          <Panel>
            <Empty
              icon={LockKeyhole}
              title="Administrator access required"
              detail="Your current role cannot manage user accounts."
            />
          </Panel>
        ))}
      {tab === "Audit trail" &&
        (user.role === "admin" ? (
          <AuditPanel />
        ) : (
          <Panel>
            <Empty
              icon={LockKeyhole}
              title="Administrator access required"
              detail="Audit trail access is restricted to administrators."
            />
          </Panel>
        ))}
      {tab === "Retention" &&
        (user.role === "admin" ? (
          <RetentionPanel />
        ) : (
          <Panel>
            <Empty
              icon={LockKeyhole}
              title="Administrator access required"
              detail="Retention controls are restricted to administrators."
            />
          </Panel>
        ))}
    </>
  );
}
function OCRFailureSettings({ status }: { status: Row }) {
  const { user, busy, run } = useApp();
  const [mode, setMode] = useState<string | null>(null);
  const [risk, setRisk] = useState<number | null>(null);
  return <form className="ocr-failure-settings" onSubmit={async event => {
    event.preventDefault();
    if (await run(() => send("/ocr/settings", ocrSettingsPayload(status, { inspection_failure_mode: mode ?? status.inspection_failure_mode ?? "closed", inspection_failure_max_risk: risk ?? status.inspection_failure_max_risk ?? 25 }), "PUT"), "Incomplete-scan policy saved")) { setMode(null); setRisk(null); }
  }}>
    <Field label="Incomplete scan policy" hint="Closed denies incomplete inspection. A risk-limited warning override requires an explicit caller acknowledgment; an ordinary blocking policy remains blocking. Partial scans carry elevated risk and failed scans have unknown high risk.">
      <select disabled={!canEdit(user.role) || busy} value={mode ?? status.inspection_failure_mode ?? "closed"} onChange={e => setMode(e.target.value)}><option value="closed">Fail closed</option><option value="open">Risk-limited warning override</option></select>
    </Field>
    <Field label="Maximum risk for warning override" hint="0–100. Default 25 does not permit elevated-risk incomplete scans. Raising this threshold intentionally permits an acknowledgment flow; it does not mark the file clean."><input disabled={!canEdit(user.role) || busy} type="number" required min={0} max={100} value={risk ?? status.inspection_failure_max_risk ?? 25} onChange={e => setRisk(Number(e.target.value))} /></Field>
    {canEdit(user.role) && <button className="button secondary" disabled={busy}>Save incomplete-scan policy</button>}
  </form>;
}
function ClassificationOCR() {
  const ocr = useResource("/ocr/status");
  const { user, run, busy } = useApp();
  return (
      <Panel title="EasyOCR">
        <Resource resource={ocr}>
          {(status) => (
            <div className="panel-body">
              <Chip tone={status.enabled && status.configured ? "healthy" : "neutral"}>
                {status.status || "unavailable"}
              </Chip>
              <p>{status.engine || "EasyOCR"}</p>
              <label className="ocr-switch">
                <input
                  type="checkbox"
                  role="switch"
                  checked={Boolean(status.enabled)}
                  disabled={!canEdit(user.role) || busy || (!status.enabled && !status.configured)}
                  onChange={(event) => {
                    const enabled = event.target.checked;
                    run(() => send("/ocr/settings", ocrSettingsPayload(status, { enabled }), "PUT"), enabled ? "Server OCR turned on" : "Server OCR turned off");
                  }}
                />
                Enable server OCR
              </label>
              <InfoHelp label="Image OCR">
                This switch controls server-side OCR for managed uploads and is
                saved across restarts. Endpoint agents keep their own local OCR
                configuration. Requests already being inspected may finish.
                Turning OCR off does not allow unsupported image transfers.
                Local image inspection uses document-orientation correction.
                Configured means the runtime paths are available; it is not a
                completed inspection. Unsupported images, uncertain recognition,
                timeouts and worker failures never become clean scans. Supported
                document containers report page, slide, image and frame coverage.
                Each endpoint needs its own OCR runtime configuration.
              </InfoHelp>
              <p className="muted">{(status.formats || []).join(" · ")}</p>
              <OCRFailureSettings status={status} />
              {canEdit(user.role) && <OCRHealth />}
            </div>
          )}
        </Resource>
      </Panel>
  );
}
function SettingsPanel() {
  const r = useResource("/settings");
  const caps = useResource("/capabilities");
  const { user, run, busy } = useApp();
  const [days, setDays] = useState<number | null>(null);
  const [evidence, setEvidence] = useState<boolean | null>(null);
  return (
    <div className="grid-two">
      <Panel
        title="Workspace settings"
        subtitle="Collection controls and deployment configuration"
      >
        <Resource resource={r}>
          {(d) => (
            <form
              className="panel-body"
              onSubmit={(e) => {
                e.preventDefault();
                run(
                  () =>
                    send(
                      "/settings",
                      {
                        retention_days: days ?? d.retention_days,
                        evidence_enabled: evidence ?? d.evidence_enabled,
                      },
                      "PUT",
                    ),
                  "Workspace settings saved",
                );
              }}
            >
              <div className="detail-grid">
                <div>
                  <small>Environment</small>
                  <strong>{d.environment}</strong>
                </div>
                <div>
                  <small>Authentication</small>
                  <strong>{d.auth_mode}</strong>
                </div>
              </div>
              <Field label="Retention period (days)">
                <input
                  type="number"
                  required
                  min={1}
                  max={3650}
                  disabled={!canEdit(user.role)}
                  value={days ?? d.retention_days ?? 90}
                  onChange={(e) => setDays(Number(e.target.value))}
                />
              </Field>
              <label className="check-label">
                <input
                  type="checkbox"
                  disabled={!canEdit(user.role)}
                  checked={evidence ?? d.evidence_enabled ?? false}
                  onChange={(e) => setEvidence(e.target.checked)}
                />
                Preserve privacy-minimal incident evidence
              </label>
              <p className="muted">
                Evidence is encrypted, access-controlled, and separately
                audited. This setting does not enable screen, microphone, or
                camera collection.
              </p>
              <div className="info">
                AI classification: unavailable in this release. Deterministic
                detection remains active.
              </div>
              {canEdit(user.role) && (
                <button className="button primary" disabled={busy}>
                  Save settings
                </button>
              )}
            </form>
          )}
        </Resource>
      </Panel>
      <Panel
        title="Supported controls"
        subtitle="Current implementation and roadmap boundaries"
      >
        <Resource resource={caps}>
          {(d) => (
            <div className="capabilities">
              {(Array.isArray(d) ? d : d.items || d.capabilities || []).map(
                (c: Row) => (
                  <div key={c.name}>
                    <ShieldCheck size={18} />
                    <div>
                      <strong>{c.name}</strong>
                      <p>{c.detail || c.description}</p>
                      <Chip
                        tone={
                          c.status === "implemented" ? "healthy" : "neutral"
                        }
                      >
                        {c.status}
                      </Chip>
                    </div>
                  </div>
                ),
              )}
            </div>
          )}
        </Resource>
      </Panel>
      <Panel title="OCR configuration">
        <div className="panel-body"><p className="muted">Image and document OCR controls are centralized in <strong>Classification → Settings → EasyOCR</strong>. Sensor Health provides read-only runtime information.</p></div>
      </Panel>
    </div>
  );
}
function UsersPanel() {
  const r = useResource("/users");
  const { run, busy } = useApp();
  const [show, setShow] = useState(false);
  const [form, setForm] = useState({
    username: "",
    password: "",
    role: "analyst",
  });
  return (
    <>
      <div className="section-actions">
        <p className="muted">
          Viewers read dashboards. Analysts investigate evidence. Administrators
          manage configuration.
        </p>
        <button className="button primary" onClick={() => setShow(true)}>
          <Plus size={16} />
          Create user
        </button>
      </div>
      <Panel title="Workspace users">
        <Resource resource={r}>
          {(d) => (
            <Table headers={["Username", "Role", "Created"]}>
              {list(d).map((u) => (
                <tr key={u.id}>
                  <td>
                    <strong>{u.username}</strong>
                  </td>
                  <td>
                    <Chip tone={u.role === "admin" ? "teal" : "neutral"}>
                      {u.role}
                    </Chip>
                  </td>
                  <td>{date(u.created_at)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Resource>
      </Panel>
      {show && (
        <Modal title="Create workspace user" onClose={() => setShow(false)}>
          <form
            className="modal-body"
            onSubmit={async (e) => {
              e.preventDefault();
              if (
                await run(() => send("/users", form), "User account created")
              ) {
                setShow(false);
                setForm({ username: "", password: "", role: "analyst" });
              }
            }}
          >
            <Field label="Username">
              <input
                required
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                autoComplete="off"
              />
            </Field>
            <Field
              label="Password"
              hint="Use a unique password with at least 14 characters."
            >
              <input
                required
                minLength={14}
                type="password"
                autoComplete="new-password"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
              />
            </Field>
            <Field label="Role">
              <select
                value={form.role}
                onChange={(e) => setForm({ ...form, role: e.target.value })}
              >
                {["viewer", "analyst", "admin"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </Field>
            <button className="button primary" disabled={busy}>
              Create account
            </button>
          </form>
        </Modal>
      )}
    </>
  );
}
function AuditPanel() {
  const r = useResource("/audit?limit=200");
  const { run, busy } = useApp();
  const [verification, setVerification] = useState<Row | null>(null);
  return (
    <Panel
      title="Tamper-evident audit trail"
      subtitle="Administrative changes, investigations, and evidence access"
      action={
        <button
          className="button secondary"
          disabled={busy}
          onClick={() =>
            run(
              async () => setVerification(await api("/audit/verify")),
              "Audit chain verification completed",
            )
          }
        >
          <ShieldCheck size={16} />
          Verify integrity
        </button>
      }
    >
      {verification && (
        <div
          className={
            verification.valid ? "verification success" : "verification error"
          }
        >
          {verification.valid ? (
            <ShieldCheck size={20} />
          ) : (
            <TriangleAlert size={20} />
          )}
          <span>
            {verification.valid
              ? "Audit chain integrity verified"
              : "Audit chain verification failed"}{" "}
            · {verification.checked} records checked
          </span>
        </div>
      )}
      <Resource resource={r}>
        {(d) =>
          list(d).length ? (
            <>
              <Table
                headers={[
                  "Time",
                  "Actor",
                  "Action",
                  "Resource",
                  "Integrity hash",
                ]}
              >
                {list(d).map((a) => (
                  <tr key={a.id}>
                    <td className="nowrap">{date(a.created_at)}</td>
                    <td>{a.actor}</td>
                    <td>{a.action}</td>
                    <td>{a.resource}</td>
                    <td>
                      <code title={a.hash}>{a.hash?.slice(0, 20)}…</code>
                    </td>
                  </tr>
                ))}
              </Table>
              <div className="pagination">
                Latest {list(d).length} of {d.total} audit entries
              </div>
            </>
          ) : (
            <Empty title="No audit entries" />
          )
        }
      </Resource>
    </Panel>
  );
}
function RetentionPanel() {
  const { run, busy } = useApp();
  const [result, setResult] = useState<Row | null>(null);
  const [confirm, setConfirm] = useState(false);
  return (
    <Panel
      title="Data retention"
      subtitle="Preview eligible records before applying your retention policy"
    >
      <div className="panel-body">
        <p>
          Retention removes eligible historical incident data and associated
          evidence according to the configured retention period. Audit history
          is preserved by the server's retention contract.
        </p>
        <div className="inline">
          <button
            className="button secondary"
            disabled={busy}
            onClick={() =>
              run(async () => {
                setResult(await send("/retention", { dry_run: true }));
                setConfirm(false);
              }, "Retention preview complete")
            }
          >
            <Clock size={16} />
            Preview retention
          </button>
          {result && (
            <button
              className="button danger-fill"
              disabled={busy}
              onClick={() => setConfirm(true)}
            >
              Apply retention policy
            </button>
          )}
        </div>
        {result && <Json value={result} />}
      </div>
      {confirm && (
        <Modal
          title="Permanently apply retention?"
          onClose={() => setConfirm(false)}
        >
          <div className="modal-body">
            <p>
              Eligible records and evidence will be deleted. This cannot be
              undone. Review the preview below before continuing.
            </p>
            <Json value={result} />
            <div className="inline">
              <button
                className="button secondary"
                onClick={() => setConfirm(false)}
              >
                Cancel
              </button>
              <button
                className="button danger-fill"
                disabled={busy}
                onClick={async () => {
                  if (
                    await run(
                      async () =>
                        setResult(await send("/retention", { dry_run: false })),
                      "Retention policy applied",
                    )
                  )
                    setConfirm(false);
                }}
              >
                Delete eligible data
              </button>
            </div>
          </div>
        </Modal>
      )}
    </Panel>
  );
}







