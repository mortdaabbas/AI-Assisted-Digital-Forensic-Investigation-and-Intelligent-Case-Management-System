import { useEffect } from "react";
import { motion } from "motion/react";
import {
  ArrowRight,
  BrainCircuit,
  Eye,
  FileSearch,
  Fingerprint,
  Loader2,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { api } from "@/lib/api";
import { useRequirementCheck } from "@/lib/requirements";
import { useElapsedSeconds } from "@/lib/useElapsedSeconds";
import { useBootstrap } from "@/lib/queries";
import { RequirementsPanel } from "@/components/RequirementsPanel";
import { cn } from "@/lib/cn";

const PILLARS = [
  {
    icon: FileSearch,
    title: "Investigate",
    body: "Case dossiers, evidence locker, provenance-tracked timelines and a live 3D evidence constellation.",
    tone: "pulse",
  },
  {
    icon: BrainCircuit,
    title: "Train & Validate",
    body: "Schema-checked datasets, grouped split warnings, streaming training console and candidates that never overwrite active models.",
    tone: "violet",
  },
  {
    icon: Radar,
    title: "Read-only Machine Test",
    body: "Export event channels, score a memory image when Volatility is present and review command lines without changing the host.",
    tone: "bronze",
  },
];

const TONES: Record<string, string> = {
  pulse: "border-pulse-400/20 bg-pulse-400/[0.07] text-pulse-300",
  violet: "border-violet-400/20 bg-violet-400/[0.07] text-violet-300",
  bronze: "border-bronze-300/25 bg-bronze-400/[0.07] text-bronze-200",
};

/** Compact orbiting emblem that keeps the Welcome screen alive while pre-flight checks run. */
function DynamicEmblem() {
  return (
    <div
      data-testid="welcome-dynamic-emblem"
      className="relative h-32 w-32 shrink-0 sm:h-44 sm:w-44"
      aria-hidden="true"
    >
      <div className="absolute inset-1 rounded-full bg-pulse-400/12 blur-2xl" />
      <motion.div
        className="absolute inset-1 rounded-full border border-bronze-300/25"
        animate={{ rotate: 360 }}
        transition={{ duration: 70, repeat: Infinity, ease: "linear" }}
      >
        <span className="absolute left-1/2 top-0 h-1.5 w-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-bronze-300 shadow-[0_0_10px_rgba(226,194,131,0.9)]" />
        <span className="absolute bottom-3 left-3 h-1 w-1 rounded-full bg-pulse-400" />
      </motion.div>
      <motion.div
        className="absolute inset-4 rounded-full border border-dashed border-pulse-400/25"
        animate={{ rotate: -360 }}
        transition={{ duration: 48, repeat: Infinity, ease: "linear" }}
      >
        <span className="absolute right-2 top-1/3 h-1 w-1 rounded-full bg-pulse-300" />
        <span className="absolute bottom-1 left-1/2 h-1 w-1 -translate-x-1/2 rounded-full bg-violet-300" />
      </motion.div>
      <div className="absolute inset-0 flex items-center justify-center">
        <motion.img
          src="/logo.svg"
          alt=""
          className="relative h-[78%] w-[78%] drop-shadow-[0_14px_30px_rgba(0,0,0,0.72)]"
          animate={{ y: [0, -5, 0] }}
          transition={{ duration: 6, repeat: Infinity, ease: "easeInOut" }}
        />
      </div>
    </div>
  );
}

export function Welcome({ onEnter }: { onEnter: () => void }) {
  const { data } = useBootstrap();
  const check = useRequirementCheck();
  const stats = data?.stats;
  const canEnter = check.result.canEnter && !check.loading;
  const waiting = check.desktop && check.loading;
  const blocked = check.desktop && !check.loading && !check.result.canEnter;
  const elapsedSeconds = useElapsedSeconds(waiting);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.key !== "Enter" || event.defaultPrevented || event.repeat) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        typeof target.closest === "function" &&
        target.closest("input, textarea, select, button, a, [contenteditable='true']")
      ) {
        return;
      }
      if (!canEnter) return;
      event.preventDefault();
      onEnter();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onEnter, canEnter]);

  return (
    <div className="relative flex min-h-screen flex-col overflow-hidden bg-ink-950 text-mist-100">
      {/* Atmosphere */}
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_50%_-10%,rgba(78,210,228,0.17),transparent_55%),radial-gradient(ellipse_at_85%_80%,rgba(207,165,94,0.12),transparent_50%),radial-gradient(ellipse_at_10%_75%,rgba(118,101,230,0.12),transparent_45%)]" />
        <div className="bg-grid-fine absolute inset-0 opacity-70 [mask-image:radial-gradient(ellipse_at_center,black_20%,transparent_78%)]" />
        <div className="bg-noise absolute inset-0 opacity-[0.035] mix-blend-overlay" />
        {/* Ziggurat silhouette */}
        <svg
          viewBox="0 0 1440 520"
          preserveAspectRatio="xMidYMax slice"
          className="absolute inset-x-0 bottom-0 h-[46vh] w-full opacity-[0.32]"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="zig-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#0d2138" stopOpacity="0.15" />
              <stop offset="100%" stopColor="#050910" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="zig-line" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#cfa55e" stopOpacity="0" />
              <stop offset="35%" stopColor="#e2c283" stopOpacity="0.7" />
              <stop offset="65%" stopColor="#4ed2e4" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#cfa55e" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path d="M0 520V400h310l70-52h160l60-46h100l42-30h86v-44h84v44h86l42 30h100l60 46h160l70 52h310v120z" fill="url(#zig-fill)" />
          <g stroke="url(#zig-line)" strokeWidth="1.3" fill="none">
            <path d="M0 400h310l70-52h160l60-46h100l42-30h86v-44h84v44h86l42 30h100l60 46h160l70 52h310" />
            <path d="M310 400l70 52M1130 400l-70 52M540 348l60 46M900 348l-60 46M700 302l42 30M740 302l-42 30M720 258v-44" opacity="0.55" />
            <path d="M140 520h1160M240 460h960M370 414h700M500 368h440M610 326h220" opacity="0.35" />
          </g>
          <g fill="#e2c283" opacity="0.65">
            <circle cx="720" cy="204" r="3" />
            <circle cx="660" cy="288" r="2" />
            <circle cx="780" cy="288" r="2" />
            <circle cx="560" cy="342" r="2" />
            <circle cx="880" cy="342" r="2" />
            <circle cx="400" cy="396" r="2" />
            <circle cx="1040" cy="396" r="2" />
          </g>
        </svg>
      </div>

      {/* Top strip */}
      <header className="relative z-10 flex items-center justify-between gap-4 px-6 py-5 sm:px-10">
        <div className="flex min-w-0 items-center gap-3">
          <img src="/logo.svg" alt="" className="h-9 w-9 shrink-0" />
          <div className="min-w-0">
            <div className="display max-w-[620px] text-[10px] font-semibold uppercase leading-snug tracking-[0.12em] text-bronze-100 sm:text-[11px]">AI-Assisted Digital Forensic Investigation and Intelligent Case Management System</div>
            <div className="mt-0.5 text-[10px] font-medium uppercase tracking-[0.28em] text-mist-500">Forensic Workstation</div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="chip border-bronze-300/20 bg-bronze-400/[0.07] text-bronze-200">v{data?.app.display_version || "1.0beta"}</span>
          <span className="chip hidden border-pulse-400/20 bg-pulse-400/[0.06] text-pulse-200 sm:inline-flex">
            <Lock className="h-3 w-3" /> Local-first
          </span>
        </div>
      </header>

      <main className="relative z-10 mx-auto flex w-full max-w-6xl flex-1 flex-col justify-center px-6 py-8 sm:px-10">
        <div className="grid items-center gap-10 lg:grid-cols-[1.12fr_0.88fr]">
          <motion.div
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
          >
            <div className="mb-5 flex flex-wrap items-center gap-4">
              <DynamicEmblem />
              <div className="inline-flex items-center gap-2 rounded-full border border-bronze-300/20 bg-bronze-400/[0.06] px-3 py-1.5">
                <Sparkles className="h-3.5 w-3.5 text-bronze-300" />
                <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.22em] text-bronze-200">
                  Cyber-forensic investigation suite
                </span>
              </div>
            </div>
            <h1 className="display max-w-2xl text-3xl font-semibold leading-[1.12] text-mist-50 sm:text-4xl xl:text-[2.65rem]">
              AI-Assisted Digital Forensic Investigation{" "}
              <span className="text-gradient-gold">and Intelligent Case Management System</span>
            </h1>
            <p className="mt-5 max-w-xl text-[15px] leading-relaxed text-mist-300">
              A standalone, local-first workstation for digital forensics. Investigate dossiers across an
              evidence constellation, train candidate models with honest validation, test captures on the bench,
              and run read-only machine checks — every artefact hash-tracked.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  if (canEnter) onEnter();
                }}
                disabled={!canEnter}
                className="btn btn-primary !px-5 !py-3 !text-sm shadow-[0_18px_48px_-16px_rgba(78,210,228,0.8)] disabled:cursor-not-allowed disabled:opacity-55"
              >
                {waiting ? (
                  <>
                    Starting engine... <Loader2 className="h-4 w-4 animate-spin" />
                  </>
                ) : blocked ? (
                  <>
                    Resolve requirements to enter <ShieldAlert className="h-4 w-4" />
                  </>
                ) : (
                  <>
                    Enter Workstation <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
              {waiting && (
                <span data-testid="engine-starting-note" className="inline-flex items-center gap-1.5 text-[11px] text-pulse-200">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Starting engine... {elapsedSeconds}s elapsed ·
                  one-folder runtime (no extraction)
                </span>
              )}
              {canEnter && (
                <span className="hidden items-center gap-2 text-[11px] text-mist-500 sm:inline-flex">
                  or press <span className="kbd">Enter</span>
                </span>
              )}
              {blocked && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-coral-200">
                  <ShieldAlert className="h-3.5 w-3.5" /> Required checks failed — see pre-flight panel
                </span>
              )}
            </div>

            {stats && (
              <div className="mt-7 flex flex-wrap gap-x-6 gap-y-2 font-mono text-[11px] text-mist-400">
                <span><span className="text-mist-100">{stats.cases}</span> cases</span>
                <span><span className="text-mist-100">{stats.runs}</span> scoring runs</span>
                <span><span className="text-mist-100">{stats.active_models}</span> active models</span>
                <span><span className="text-mist-100">{stats.datasets}</span> datasets</span>
                <span><span className="text-mist-100">{stats.artifacts}</span> indexed artefacts</span>
              </div>
            )}
          </motion.div>

          <motion.div
            initial={{ opacity: 0, scale: 0.97 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.55, delay: 0.1, ease: [0.22, 1, 0.36, 1] }}
            className="relative w-full"
          >
            <div className="pointer-events-none absolute -inset-4 -z-10 rounded-[2rem] bg-pulse-400/[0.06] blur-3xl" />
            <RequirementsPanel check={check} />
          </motion.div>
        </div>

        <div className="mt-10 grid gap-3.5 md:grid-cols-3">
          {PILLARS.map((pillar, index) => {
            const Icon = pillar.icon;
            return (
              <motion.div
                key={pillar.title}
                initial={{ opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.16 + index * 0.08 }}
                className="panel p-4 sm:p-5"
              >
                <div className={cn("mb-3 flex h-9 w-9 items-center justify-center rounded-xl border", TONES[pillar.tone])}>
                  <Icon className="h-4 w-4" />
                </div>
                <div className="text-[13px] font-semibold text-mist-50">{pillar.title}</div>
                <p className="mt-1.5 text-xs leading-relaxed text-mist-400">{pillar.body}</p>
              </motion.div>
            );
          })}
        </div>

        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ delay: 0.5, duration: 0.6 }}
          className="mt-8 flex flex-wrap items-center justify-between gap-3 border-t border-white/6 pt-5 text-[11px] text-mist-500"
        >
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
            <span className="inline-flex items-center gap-1.5">
              <Fingerprint className="h-3.5 w-3.5 text-bronze-300" /> Created by{" "}
              <a
                href="https://github.com/lllFreemanlll"
                target="_blank"
                rel="noreferrer"
                onClick={(event) => {
                  if (!api.isTauri()) return;
                  event.preventDefault();
                  void api.openExternal("https://github.com/lllFreemanlll");
                }}
                className="underline decoration-bronze-300/40 underline-offset-2 transition-colors hover:text-bronze-200"
              >
                Abdullah Fadil Korjy
              </a>{" "}
              &amp;{" "}
              <a
                href="https://github.com/mortdaabbas"
                target="_blank"
                rel="noreferrer"
                onClick={(event) => {
                  if (!api.isTauri()) return;
                  event.preventDefault();
                  void api.openExternal("https://github.com/mortdaabbas");
                }}
                className="underline decoration-bronze-300/40 underline-offset-2 transition-colors hover:text-bronze-200"
              >
                Mortada Abbas Fadil
              </a>
            </span>
            <span className="inline-flex items-center gap-1.5"><ShieldCheck className="h-3.5 w-3.5 text-mint-400" /> Read-only host inspection</span>
            <span className="inline-flex items-center gap-1.5"><Eye className="h-3.5 w-3.5 text-pulse-300" /> No silent uploads</span>
          </div>
          <span className="max-w-md font-mono text-[10px] leading-relaxed">AI-Assisted Digital Forensic Investigation and Intelligent Case Management System · {data?.app.display_version || "1.0beta"}</span>
        </motion.div>
      </main>
    </div>
  );
}
