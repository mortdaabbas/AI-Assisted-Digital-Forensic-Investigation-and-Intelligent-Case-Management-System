import { NavLink, useLocation } from "react-router-dom";
import {
  Activity,
  BookOpenText,
  Boxes,
  BrainCircuit,
  Crosshair,
  Database,
  FileSearch,
  Fingerprint,
  FlaskConical,
  Gauge,
  History,
  LayoutDashboard,
  Radar,
  ScanLine,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import { useAppStore } from "@/store/app";
import { useBootstrap } from "@/lib/queries";
import { relativeTime } from "@/lib/format";
import { StatusDot } from "@/components/ui/Badge";

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  badge?: string;
  end?: boolean;
}

interface NavSection {
  label: string;
  items: NavItem[];
}

export const NAV_SECTIONS: NavSection[] = [
  {
    label: "Investigate",
    items: [
      { to: "/", label: "Dashboard", icon: <LayoutDashboard className="h-[17px] w-[17px]" />, end: true },
      { to: "/cases", label: "Cases", icon: <FileSearch className="h-[17px] w-[17px]" /> },
      { to: "/timeline", label: "Timeline", icon: <History className="h-[17px] w-[17px]" /> },
      { to: "/evidence", label: "Evidence Locker", icon: <Boxes className="h-[17px] w-[17px]" /> },
    ],
  },
  {
    label: "Engine Room",
    items: [
      { to: "/machine-test", label: "Machine Test", icon: <Radar className="h-[17px] w-[17px]" />, badge: "LIVE" },
      { to: "/scans", label: "Scan History", icon: <ScanLine className="h-[17px] w-[17px]" /> },
      { to: "/training", label: "Training Studio", icon: <BrainCircuit className="h-[17px] w-[17px]" /> },
      { to: "/test-bench", label: "Test Bench", icon: <FlaskConical className="h-[17px] w-[17px]" /> },
      { to: "/trace-lab", label: "Trace Lab", icon: <Fingerprint className="h-[17px] w-[17px]" /> },
      { to: "/ioc-lab", label: "IOC Lab", icon: <Crosshair className="h-[17px] w-[17px]" /> },
      { to: "/models", label: "Model Vault", icon: <ShieldCheck className="h-[17px] w-[17px]" /> },
      { to: "/datasets", label: "Datasets", icon: <Database className="h-[17px] w-[17px]" /> },
    ],
  },
  {
    label: "System",
    items: [
      { to: "/database", label: "Database", icon: <Gauge className="h-[17px] w-[17px]" /> },
      { to: "/audit", label: "Audit & Health", icon: <Activity className="h-[17px] w-[17px]" /> },
      { to: "/settings", label: "Settings", icon: <Settings className="h-[17px] w-[17px]" /> },
    ],
  },
];

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const { data } = useBootstrap();
  const sync = data?.sync;
  const stats = data?.stats;
  const location = useLocation();

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-start gap-3 px-5 pb-5 pt-6">
        <div className="relative shrink-0">
          <div className="absolute -inset-2 rounded-full bg-pulse-400/10 blur-xl" />
          <img src="/logo.svg" alt="" className="relative h-11 w-11" />
        </div>
        <div className="min-w-0">
          <div className="display text-[11px] font-semibold leading-[1.3] tracking-wide text-bronze-100">AI-Assisted Digital Forensic Investigation and Intelligent Case Management System</div>
          <div className="mt-1 text-[10px] font-semibold uppercase tracking-[0.2em] text-mist-500">Forensic Workstation</div>
        </div>
      </div>

      <div className="mx-4 mb-4 flex items-center justify-between rounded-xl border border-bronze-300/15 bg-gradient-to-r from-bronze-400/[0.08] to-transparent px-3 py-2.5">
        <div className="flex items-center gap-2">
          <StatusDot tone={sync?.state === "error" ? "coral" : sync?.state === "syncing" ? "amber" : sync?.state === "preview" ? "bronze" : "mint"} pulse={sync?.state === "syncing"} />
          <span className="text-[11px] font-semibold text-mist-200">Integrated DB</span>
        </div>
        <span className="font-mono text-[10px] text-mist-400">{sync?.state || "loading"}</span>
      </div>

      <nav className="scroll-slim flex-1 overflow-y-auto px-3 pb-4">
        {NAV_SECTIONS.map((section) => (
          <div key={section.label} className="mb-5">
            <div className="eyebrow mb-2 px-3 text-[10px]">{section.label}</div>
            <div className="space-y-0.5">
              {section.items.map((item) => {
                const active = item.end ? location.pathname === item.to : location.pathname === item.to || location.pathname.startsWith(`${item.to}/`);
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={onNavigate}
                    className={cn(
                      "group relative flex items-center gap-3 rounded-xl px-3 py-2.5 text-[13px] font-medium transition-all duration-150",
                      active
                        ? "bg-gradient-to-r from-pulse-400/14 via-pulse-400/[0.06] to-transparent text-mist-50"
                        : "text-mist-400 hover:bg-white/[0.04] hover:text-mist-100",
                    )}
                  >
                    {active && <span className="absolute left-0 top-1/2 h-5 w-[2px] -translate-y-1/2 rounded-full bg-pulse-300 shadow-[0_0_12px_rgba(78,210,228,0.8)]" />}
                    <span className={cn("transition-colors", active ? "text-pulse-300" : "text-mist-500 group-hover:text-mist-300")}>{item.icon}</span>
                    <span className="flex-1">{item.label}</span>
                    {item.badge && (
                      <span className="rounded-md border border-pulse-400/25 bg-pulse-400/10 px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-wider text-pulse-200">{item.badge}</span>
                    )}
                    {item.to === "/cases" && stats && <span className="font-mono text-[10px] text-mist-500">{stats.cases}</span>}
                    {item.to === "/trace-lab" && stats && <span className="font-mono text-[10px] text-mist-500">{stats.trace_analyses ?? 0}</span>}
                    {item.to === "/models" && stats && <span className="font-mono text-[10px] text-mist-500">{stats.active_models}</span>}
                    {item.to === "/datasets" && stats && <span className="font-mono text-[10px] text-mist-500">{stats.datasets}</span>}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="m-3 rounded-xl border border-white/6 bg-ink-950/50 p-3">
        <div className="flex items-start gap-2 text-[10.5px] font-semibold leading-snug text-mist-200">
          <BookOpenText className="mt-0.5 h-3.5 w-3.5 shrink-0 text-bronze-300" />
          <span>AI-Assisted Digital Forensic Investigation and Intelligent Case Management System</span>
        </div>
        <div className="mt-1.5 flex items-center justify-between text-[10px] text-mist-500">
          <span>Workstation v{data?.app.display_version || "1.2.0beta.2"}</span>
          <span className="font-mono">{data?.health?.integrity === "ok" ? "DB integrity OK" : "check health"}</span>
        </div>
        <div className="mt-2 flex items-center justify-between text-[10px] text-mist-500">
          <span className="inline-flex items-center gap-1.5"><ShieldCheck className="h-3 w-3 text-mint-400" /> Host protected</span>
          <span className="font-mono">{sync?.last_synced_at ? relativeTime(sync.last_synced_at) : "not synced"}</span>
        </div>
      </div>
    </div>
  );
}

export function Sidebar() {
  return (
    <aside className="fixed inset-y-0 left-0 z-30 hidden w-[264px] border-r border-white/[0.06] bg-ink-900/80 backdrop-blur-xl lg:block">
      <SidebarContent />
    </aside>
  );
}

export function MobileSidebar() {
  const open = useAppStore((state) => state.mobileNavOpen);
  const setOpen = useAppStore((state) => state.setMobileNavOpen);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 lg:hidden">
      <button type="button" aria-label="Close navigation" className="absolute inset-0 bg-ink-950/80 backdrop-blur-sm" onClick={() => setOpen(false)} />
      <aside className="absolute inset-y-0 left-0 w-[280px] border-r border-white/10 bg-ink-900 shadow-2xl">
        <button type="button" className="icon-btn absolute right-3 top-4" onClick={() => setOpen(false)} aria-label="Close menu">
          <X className="h-4 w-4" />
        </button>
        <SidebarContent onNavigate={() => setOpen(false)} />
      </aside>
    </div>
  );
}
