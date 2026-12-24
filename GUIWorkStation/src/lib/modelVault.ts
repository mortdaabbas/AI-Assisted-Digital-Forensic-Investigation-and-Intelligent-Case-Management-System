import type { Model } from "@/types";

export type HashState =
  | "verified"
  | "mismatch"
  | "missing"
  | "unrecorded"
  | "unhashable"
  | "superseded"
  | "historical_mismatch"
  | "historical_missing";

export type ModelStatusTone = "mint" | "coral" | "slate" | "bronze";

export interface HashVerification {
  state: HashState;
  /** True only for a verified active/history artifact; false only for an actionable active failure. */
  ok: boolean | null;
  /** Whether this row is an actionable integrity issue for an active model. */
  issue: boolean;
  label: string;
  detail: string;
  tone: ModelStatusTone;
}

export type ValidationKind = "validated" | "failed" | "unvalidated" | "not_recorded" | "other";

export interface ModelVaultStats {
  total: number;
  active: number;
  activeEngines: number;
  retired: number;
  activeValidated: number;
  activeUnvalidated: number;
  activeFailed: number;
  activeNotRecorded: number;
  retiredValidated: number;
  retiredFailed: number;
  retiredNotRecorded: number;
  hashIssues: number;
  supersededRetired: number;
  attention: number;
}

function normalizePath(value: string | null | undefined): string {
  return (value || "").trim().replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
}

function sameHash(left: string | null | undefined, right: string | null | undefined): boolean {
  if (!left || !right) return false;
  return left.trim().toLowerCase() === right.trim().toLowerCase();
}

function shortHash(value: string | null | undefined): string {
  const trimmed = (value || "").trim();
  return trimmed.length > 12 ? `${trimmed.slice(0, 12)}…` : trimmed;
}

export function isActiveModel(model: Pick<Model, "active" | "retired_at">): boolean {
  return Boolean(model.active) && !model.retired_at;
}

function activePathOwner(model: Model, models: Model[]): Model | null {
  const path = normalizePath(model.path);
  if (!path) return null;
  return (
    models.find(
      (other) =>
        other.id !== model.id &&
        isActiveModel(other) &&
        normalizePath(other.path) === path,
    ) || null
  );
}

/**
 * Verify a model's recorded hash against the file at its path.
 *
 * Retired rows preserve historical hashes while several generations reuse the
 * same bundled artifact path. When that path is now occupied by an active
 * model, a differing historical hash is expected ("superseded") rather than a
 * live integrity failure. Only active-model mismatches/missing files are
 * actionable integrity issues.
 */
export function hashStatus(model: Model, models: Model[] = []): HashVerification {
  const active = isActiveModel(model);
  const owner = activePathOwner(model, models);
  if (!model.artifact_exists) {
    if (!active) {
      return {
        state: "historical_missing",
        ok: null,
        issue: false,
        label: "Historical artifact not present",
        detail:
          "This retired model's artifact is not at the recorded path. That is expected after retirement and is not an active integrity failure.",
        tone: "slate",
      };
    }
    return {
      state: "missing",
      ok: false,
      issue: true,
      label: "Artifact missing",
      detail: "The model file recorded in the database does not exist on disk.",
      tone: "coral",
    };
  }
  if (!model.sha256) {
    return {
      state: "unrecorded",
      ok: null,
      issue: false,
      label: "No recorded hash",
      detail:
        "The database has no registered SHA-256 for this model artifact, so integrity cannot be verified.",
      tone: "slate",
    };
  }
  if (!model.artifact_sha256_actual) {
    return {
      state: "unhashable",
      ok: null,
      issue: false,
      label: "Could not hash file",
      detail:
        "The artifact exists but no computed SHA-256 was available from the host.",
      tone: "slate",
    };
  }
  if (sameHash(model.artifact_sha256_actual, model.sha256)) {
    return {
      state: "verified",
      ok: true,
      issue: false,
      label: "Hash verified",
      detail: "Computed SHA-256 matches the registered model hash.",
      tone: "mint",
    };
  }
  if (!active) {
    if (owner) {
      if (sameHash(model.artifact_sha256_actual, owner.sha256)) {
        return {
          state: "superseded",
          ok: null,
          issue: false,
          label: "Superseded artifact",
          detail:
            `Historical artifact superseded by active model #${owner.id}. This retired model's recorded path is now used by model #${owner.id}, whose registered SHA-256 matches the file on disk. The historical hash ${shortHash(model.sha256)} is retained for audit and cannot be re-verified against the replaced file.`,
          tone: "slate",
        };
      }
      return {
        state: "historical_mismatch",
        ok: null,
        issue: false,
        label: "Retired path reused",
        detail:
          `This retired model's recorded path is now used by active model #${owner.id}. The current file matches neither the retired model's historical SHA-256 nor model #${owner.id}'s registered hash; inspect active model #${owner.id} for the actionable integrity result.`,
        tone: "slate",
      };
    }
    return {
      state: "historical_mismatch",
      ok: null,
      issue: false,
      label: "Retired · hash differs",
      detail:
        "The file at this retired model's recorded path differs from its historical registered SHA-256. The model is not active in scoring; the row is retained for provenance history.",
      tone: "slate",
    };
  }
  return {
    state: "mismatch",
    ok: false,
    issue: true,
    label: "Hash mismatch",
    detail:
      "The file on disk does not match the registered SHA-256. Do not trust this artifact until investigated.",
    tone: "coral",
  };
}

export function validationKind(status: string | null | undefined): ValidationKind {
  const value = (status || "").trim().toLowerCase();
  if (value === "validated_oof" || value === "holdout_independent") return "validated";
  if (value === "failed_test") return "failed";
  if (value === "unvalidated") return "unvalidated";
  if (!value) return "not_recorded";
  return "other";
}

/**
 * Validation warning text matching the Python engine's
 * `JobContext.validation_warnings()` semantics. Validated models return null;
 * unvalidated/failed/not-recorded models stay explicitly warned.
 */
export function validationWarning(
  status: string | null | undefined,
  note?: string | null,
): string | null {
  const kind = validationKind(status);
  if (kind === "validated") return null;
  const base =
    kind === "failed"
      ? "The active model failed its held-out validation. Scores are displayed as recorded but must not be treated as reliable."
      : "The active model is not out-of-fold validated. Treat probabilities as uncalibrated and inspect the evidence before relying on the verdict.";
  const trimmed = (note || "").trim();
  return trimmed ? `${base} ${trimmed}` : base;
}

/**
 * Validated models may carry a scope caveat (for example that OOF metrics have
 * no independent machine/campaign holdout). This is explanatory context, not a
 * validation warning, and is only returned for validated statuses.
 */
export function validationScopeNote(
  status: string | null | undefined,
  note?: string | null,
): string | null {
  if (validationKind(status) !== "validated") return null;
  const trimmed = (note || "").trim();
  return trimmed || null;
}

export interface ActiveVariantEngine {
  engine: string;
  count: number;
}

/** Engines that currently hold more than one active registry slot (schema variants). */
export function activeVariantEngines(models: Model[]): ActiveVariantEngine[] {
  const counts = new Map<string, number>();
  for (const model of models) {
    if (!isActiveModel(model)) continue;
    const engine = (model.engine || "unknown").trim().toLowerCase() || "unknown";
    counts.set(engine, (counts.get(engine) || 0) + 1);
  }
  return [...counts.entries()]
    .filter(([, count]) => count > 1)
    .map(([engine, count]) => ({ engine, count }))
    .sort((left, right) => left.engine.localeCompare(right.engine));
}

export function needsAttention(model: Model, models: Model[]): boolean {
  if (!isActiveModel(model)) return false;
  if (hashStatus(model, models).issue) return true;
  return validationKind(model.validation_status) !== "validated";
}

export function modelVaultStats(models: Model[]): ModelVaultStats {
  const stats: ModelVaultStats = {
    total: models.length,
    active: 0,
    activeEngines: 0,
    retired: 0,
    activeValidated: 0,
    activeUnvalidated: 0,
    activeFailed: 0,
    activeNotRecorded: 0,
    retiredValidated: 0,
    retiredFailed: 0,
    retiredNotRecorded: 0,
    hashIssues: 0,
    supersededRetired: 0,
    attention: 0,
  };
  const activeEngines = new Set<string>();
  for (const model of models) {
    const active = isActiveModel(model);
    const kind = validationKind(model.validation_status);
    const hash = hashStatus(model, models);
    if (active) {
      stats.active += 1;
      activeEngines.add((model.engine || "unknown").trim().toLowerCase() || "unknown");
      if (kind === "validated") stats.activeValidated += 1;
      else if (kind === "unvalidated") stats.activeUnvalidated += 1;
      else if (kind === "failed") stats.activeFailed += 1;
      else stats.activeNotRecorded += 1;
      if (hash.issue) stats.hashIssues += 1;
    } else {
      stats.retired += 1;
      if (kind === "validated") stats.retiredValidated += 1;
      else if (kind === "failed") stats.retiredFailed += 1;
      else if (kind === "not_recorded") stats.retiredNotRecorded += 1;
      if (hash.state === "superseded") stats.supersededRetired += 1;
    }
    if (needsAttention(model, models)) stats.attention += 1;
  }
  stats.activeEngines = activeEngines.size;
  return stats;
}
