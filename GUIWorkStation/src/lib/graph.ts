import { humanize } from "@/lib/format";
import type { GraphLink, GraphNode } from "@/types";

export function graphLinkLabel(kind: string): string {
  switch (kind) {
    case "has_run":
      return "has run";
    case "scored_by":
      return "scored by";
    case "recorded_model_link":
      return "recorded model link · historical/unverified";
    case "uses_dataset":
      return "uses scoring model dataset";
    case "trained_on":
      return "trained on";
    default:
      return humanize(kind);
  }
}

export function graphLinkDescription(link: GraphLink): string | null {
  if (link.kind === "recorded_model_link" || link.provenance === "historical_unverified") {
    return "Timing mismatch between the run date and the linked model registration or retirement. This edge shows the database's recorded attribution, not confirmed scoring provenance.";
  }
  if (link.kind === "uses_dataset") {
    return link.note || "Training dataset associated with the run's scoring model; a run is not itself trained.";
  }
  if (link.kind === "trained_on") {
    return link.retired
      ? "Retired model's recorded training dataset."
      : "Dataset recorded for training this model.";
  }
  return link.note || null;
}

export function runPolicyExplanation(
  node: Pick<GraphNode, "verdict" | "raw_verdict" | "policy_adjustment">,
): string | null {
  const adjustment = (node.policy_adjustment || "").trim();
  if (adjustment) {
    return node.raw_verdict && node.raw_verdict !== node.verdict
      ? `Raw model verdict ${String(node.raw_verdict)} was adjusted to ${String(node.verdict || "no verdict")}: ${adjustment}`
      : adjustment;
  }
  if (node.raw_verdict && node.verdict && node.raw_verdict !== node.verdict) {
    return `Raw model verdict ${String(node.raw_verdict)} differs from the final verdict ${String(node.verdict)}.`;
  }
  return null;
}
