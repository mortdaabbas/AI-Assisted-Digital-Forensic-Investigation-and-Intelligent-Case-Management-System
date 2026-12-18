import { useEffect, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { Command } from "cmdk";
import { Database, FileSearch, Search, ShieldCheck, Sparkles } from "lucide-react";
import { NAV_SECTIONS } from "@/components/layout/Sidebar";
import { useBootstrap } from "@/lib/queries";
import { useAppStore } from "@/store/app";
import { engineLabel } from "@/lib/format";

export function CommandPalette() {
  const open = useAppStore((state) => state.paletteOpen);
  const setOpen = useAppStore((state) => state.setPaletteOpen);
  const navigate = useNavigate();
  const { data } = useBootstrap();

  useEffect(() => {
    if (!open) return;
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [open, setOpen]);

  const cases = useMemo(() => data?.cases || [], [data]);
  const models = useMemo(() => data?.models || [], [data]);
  const datasets = useMemo(() => data?.datasets || [], [data]);

  if (!open) return null;

  const go = (path: string) => {
    setOpen(false);
    navigate(path);
  };

  return (
    <div className="fixed inset-0 z-[90] flex items-start justify-center px-4 pt-[12vh]" role="dialog" aria-modal="true" aria-label="Global search">
      <button type="button" aria-label="Close search" className="absolute inset-0 bg-ink-950/78 backdrop-blur-sm" onClick={() => setOpen(false)} />
      <div className="relative w-full max-w-2xl overflow-hidden rounded-2xl border border-white/10 bg-ink-900/95 shadow-[0_40px_120px_-20px_rgba(0,0,0,0.9)]">
        <Command label="Global search" loop>
          <div className="flex items-center gap-3 border-b border-white/7 px-4">
            <Search className="h-4 w-4 text-pulse-300" />
            <Command.Input
              autoFocus
              placeholder="Jump to a case, model, dataset, or screen…"
              className="h-14 w-full bg-transparent text-sm text-mist-50 placeholder:text-mist-500 focus:outline-none"
            />
            <span className="kbd">ESC</span>
          </div>
          <Command.List className="scroll-slim max-h-[56vh] overflow-y-auto p-2">
            <Command.Empty className="px-4 py-10 text-center text-sm text-mist-400">No matching evidence or destination.</Command.Empty>

            {cases.length > 0 && (
              <Command.Group heading="Cases" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2 [&_[cmdk-group-heading]]:font-mono [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-[0.16em] [&_[cmdk-group-heading]]:text-mist-500">
                {cases.map((item) => (
                  <Command.Item
                    key={item.id}
                    value={`case ${item.name} ${item.kind} ${item.verdict || ""} ${item.source || ""}`}
                    onSelect={() => go(`/cases/${item.id}`)}
                    className="group flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-mist-200 aria-selected:bg-pulse-400/10 aria-selected:text-mist-50"
                  >
                    <FileSearch className="h-4 w-4 text-mist-500 group-aria-selected:text-pulse-300" />
                    <span className="min-w-0 flex-1 truncate">{item.name}</span>
                    <span className="text-[10px] uppercase tracking-wider text-mist-500">{item.verdict || "unscored"}</span>
                  </Command.Item>
                ))}
              </Command.Group>
            )}

            <Command.Group heading="Models" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2 [&_[cmdk-group-heading]]:font-mono [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-[0.16em] [&_[cmdk-group-heading]]:text-mist-500">
              {models.map((model) => (
                <Command.Item
                  key={model.id}
                  value={`model ${model.id} ${model.engine} ${model.version} ${model.validation_status || ""}`}
                  onSelect={() => go(`/models?model=${model.id}`)}
                  className="group flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-mist-200 aria-selected:bg-pulse-400/10 aria-selected:text-mist-50"
                >
                  <ShieldCheck className="h-4 w-4 text-mist-500 group-aria-selected:text-pulse-300" />
                  <span className="min-w-0 flex-1 truncate">{engineLabel(model.engine)} · {model.version || `Model #${model.id}`}</span>
                  <span className="text-[10px] text-mist-500">{model.active ? "active" : "retired"}</span>
                </Command.Item>
              ))}
            </Command.Group>

            <Command.Group heading="Datasets" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2 [&_[cmdk-group-heading]]:font-mono [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-[0.16em] [&_[cmdk-group-heading]]:text-mist-500">
              {datasets.map((dataset) => (
                <Command.Item
                  key={dataset.id}
                  value={`dataset ${dataset.name} ${dataset.path || ""}`}
                  onSelect={() => go("/datasets")}
                  className="group flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-mist-200 aria-selected:bg-pulse-400/10 aria-selected:text-mist-50"
                >
                  <Database className="h-4 w-4 text-mist-500 group-aria-selected:text-pulse-300" />
                  <span className="min-w-0 flex-1 truncate">{dataset.name}</span>
                  <span className="font-mono text-[10px] text-mist-500">{dataset.status}</span>
                </Command.Item>
              ))}
            </Command.Group>

            <Command.Group heading="Navigate" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2 [&_[cmdk-group-heading]]:font-mono [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-[0.16em] [&_[cmdk-group-heading]]:text-mist-500">
              {NAV_SECTIONS.flatMap((section) => section.items).map((item) => (
                <Command.Item
                  key={item.to}
                  value={`go ${item.label}`}
                  onSelect={() => go(item.to)}
                  className="group flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-mist-200 aria-selected:bg-pulse-400/10 aria-selected:text-mist-50"
                >
                  <Sparkles className="h-3.5 w-3.5 text-mist-500 group-aria-selected:text-pulse-300" />
                  <span>{item.label}</span>
                </Command.Item>
              ))}
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </div>
  );
}
