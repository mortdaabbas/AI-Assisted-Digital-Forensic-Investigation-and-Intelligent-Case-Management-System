import { Link } from "react-router-dom";
import { ArrowLeft, Compass, FileSearch, LayoutDashboard, Settings } from "lucide-react";
import { Panel } from "@/components/ui/Card";

export function NotFound() {
  return (
    <div className="flex min-h-[62vh] items-center justify-center">
      <Panel className="w-full max-w-2xl p-8 text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-bronze-300/20 bg-bronze-400/[0.07] text-bronze-300">
          <Compass className="h-6 w-6" />
        </div>
        <div className="eyebrow mt-4">Route not found</div>
        <h1 className="display mt-1.5 text-2xl font-semibold text-mist-50">This corridor is not on the map</h1>
        <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-mist-400">
          The requested workstation screen does not exist. Return to the command center or pick a documented section below.
        </p>
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          <Link to="/" className="btn btn-primary !py-1.5 !text-[11px]">
            <LayoutDashboard className="h-3.5 w-3.5" /> Dashboard
          </Link>
          <Link to="/cases" className="btn !py-1.5 !text-[11px]">
            <FileSearch className="h-3.5 w-3.5" /> Case dossiers
          </Link>
          <Link to="/settings" className="btn !py-1.5 !text-[11px]">
            <Settings className="h-3.5 w-3.5" /> Settings
          </Link>
          <Link to="/" className="btn btn-ghost !py-1.5 !text-[11px]">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to safety
          </Link>
        </div>
      </Panel>
    </div>
  );
}
