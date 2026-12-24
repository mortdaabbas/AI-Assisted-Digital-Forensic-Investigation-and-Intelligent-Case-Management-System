import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ValidationBadge } from "@/components/ui/Badge";
import { PolicyNotice, ValidationScopeNotice, ValidationWarningsNotice } from "@/components/ui/Notices";
import {
  activeVariantEngines,
  hashStatus,
  isActiveModel,
  modelVaultStats,
  needsAttention,
  validationKind,
  validationScopeNote,
  validationWarning,
} from "@/lib/modelVault";
import {
  graphLinkDescription,
  graphLinkLabel,
  runPolicyExplanation,
} from "@/lib/graph";
import {
  cmdlineProcessBreakdown,
  cmdlineUnscoredReasons,
  flaggedProcessRows,
} from "@/lib/scanOutput";
import {
  captureUnscoredDetail,
  isCaptureScored,
  summarizeCaptures,
  unscoredCaptureNotice,
} from "@/lib/testOutput";
import type { Model, TestCaptureResult } from "@/types";

const EVENTLOG_PATH = "backend/app/models/xgboost_eventlog_model.json";
const ACTIVE_SHA = "fb6becc131e531739e97d34c6c71a1e5d50a93b05702dbeb429cc44b73f04795";

function model(overrides: Partial<Model>): Model {
  return {
    id: 1,
    engine: "eventlog",
    version: "test-model",
    path: EVENTLOG_PATH,
    sha256: ACTIVE_SHA,
    params: {},
    metrics: {},
    trained_at: "2026-12-18T15:20:06",
    created_at: "2026-12-18 12:22:34",
    dataset_id: 1,
    dataset_name: "eventlog_training_data",
    dataset_sha256: null,
    feature_schema_version: "eventlog-v1",
    split: {},
    code_commit: null,
    train_rows: null,
    test_rows: null,
    manifest_path: null,
    provenance_source: "trained",
    provenance_note: null,
    retired_at: null,
    validation_status: "validated_oof",
    validation_note: null,
    registry: { engine: "eventlog", role: "default", activated_at: "2026-12-18 12:22:34" },
    active: true,
    manifest: null,
    artifact_exists: true,
    artifact_sha256_actual: ACTIVE_SHA,
    ...overrides,
  };
}

function vaultModels(): Model[] {
  const retiredAt = "2026-12-18 12:22:34";
  return [
    model({ id: 1, engine: "cmdline", path: "backend/app/models/xgboost_cmdline_model.json", validation_status: "unvalidated", created_at: "2026-11-01 00:00:00" }),
    model({ id: 4, engine: "memory", path: "backend/app/models/xgboost_memory_full_model.json", validation_status: "failed_test", created_at: "2026-11-01 00:00:00" }),
    model({ id: 5, engine: "memory", path: "backend/app/models/xgboost_memory_model.json", validation_status: "failed_test", created_at: "2026-11-01 00:00:00" }),
    model({ id: 10, engine: "eventlog", path: EVENTLOG_PATH, validation_status: "validated_oof", created_at: "2026-12-18 12:22:34", trained_at: "2026-12-18T15:20:06" }),
    model({ id: 2, engine: "eventlog", path: EVENTLOG_PATH, sha256: "973d0b", validation_status: null, active: false, retired_at: "2026-11-22 12:07:15", registry: null, created_at: "2026-11-01 00:00:00" }),
    model({ id: 7, engine: "eventlog", path: EVENTLOG_PATH, sha256: "2163e0", validation_status: null, active: false, retired_at: "2026-11-26 13:25:50", registry: null, created_at: "2026-11-01 00:00:00" }),
    model({ id: 9, engine: "eventlog", path: EVENTLOG_PATH, sha256: "61561b", validation_status: "validated_oof", active: false, retired_at: retiredAt, registry: null, created_at: "2026-11-26 13:25:50" }),
  ];
}

describe("Model Vault provenance and validation presentation", () => {
  it("treats a reused artifact path on retired models as superseded, not an active hash failure", () => {
    const models = vaultModels();
    const active = models.find((item) => item.id === 10)!;
    const activeStatus = hashStatus(active, models);
    expect(activeStatus.state).toBe("verified");
    expect(activeStatus.ok).toBe(true);
    expect(activeStatus.issue).toBe(false);

    for (const id of [2, 7, 9]) {
      const retired = models.find((item) => item.id === id)!;
      const status = hashStatus(retired, models);
      expect(status.state).toBe("superseded");
      expect(status.ok).toBeNull();
      expect(status.issue).toBe(false);
      expect(status.detail).toContain("active model #10");
      expect(status.label).not.toBe("Hash mismatch");
    }
  });

  it("keeps active hash mismatches and missing active artifacts actionable", () => {
    const models = vaultModels();
    const active = models.find((item) => item.id === 10)!;
    const mismatch = hashStatus({ ...active, artifact_sha256_actual: "tampered" }, models);
    expect(mismatch.state).toBe("mismatch");
    expect(mismatch.issue).toBe(true);
    const missing = hashStatus({ ...active, artifact_exists: false, artifact_sha256_actual: null }, models);
    expect(missing.state).toBe("missing");
    expect(missing.issue).toBe(true);
    const retiredMissing = hashStatus(
      { ...models.find((item) => item.id === 2)!, artifact_exists: false, artifact_sha256_actual: null },
      models,
    );
    expect(retiredMissing.issue).toBe(false);
    expect(retiredMissing.state).toBe("historical_missing");
  });

  it("separates active validation stats from retired history and only flags active attention items", () => {
    const models = vaultModels();
    expect(validationKind(null)).toBe("not_recorded");
    expect(validationKind("unvalidated")).toBe("unvalidated");
    expect(isActiveModel(models.find((item) => item.id === 10)!)).toBe(true);
    expect(isActiveModel(models.find((item) => item.id === 9)!)).toBe(false);

    const stats = modelVaultStats(models);
    expect(stats.total).toBe(7);
    expect(stats.active).toBe(4);
    expect(stats.activeEngines).toBe(3);
    expect(activeVariantEngines(models)).toEqual([{ engine: "memory", count: 2 }]);
    expect(stats.retired).toBe(3);
    expect(stats.activeValidated).toBe(1);
    expect(stats.activeUnvalidated).toBe(1);
    expect(stats.activeFailed).toBe(2);
    expect(stats.retiredNotRecorded).toBe(2);
    expect(stats.retiredValidated).toBe(1);
    expect(stats.hashIssues).toBe(0);
    expect(stats.supersededRetired).toBe(3);
    expect(stats.attention).toBe(3);

    expect(needsAttention(models.find((item) => item.id === 10)!, models)).toBe(false);
    expect(needsAttention(models.find((item) => item.id === 1)!, models)).toBe(true);
    expect(needsAttention(models.find((item) => item.id === 4)!, models)).toBe(true);
    expect(needsAttention(models.find((item) => item.id === 2)!, models)).toBe(false);
    expect(needsAttention(models.find((item) => item.id === 9)!, models)).toBe(false);
  });

  it("renders a missing validation record without mislabelling it as unvalidated", () => {
    render(
      <div>
        <ValidationBadge status={null} />
        <ValidationBadge status="unvalidated" />
      </div>,
    );
    expect(screen.getByText("Validation not recorded")).toBeInTheDocument();
    expect(screen.getAllByText("Unvalidated")).toHaveLength(1);
  });

  it("separates validated scope caveats from honest validation warnings", () => {
    const caveat = "Grouped 5-fold out-of-fold metrics only; no independent machine or campaign holdout.";
    expect(validationWarning("validated_oof", caveat)).toBeNull();
    expect(validationScopeNote("validated_oof", caveat)).toBe(caveat);
    expect(validationScopeNote("holdout_independent", caveat)).toBe(caveat);

    const failed = validationWarning("failed_test", "0/4 malicious captures detected.");
    expect(failed).toContain("failed its held-out validation");
    expect(failed).toContain("0/4 malicious captures detected.");
    expect(validationScopeNote("failed_test", "0/4 malicious captures detected.")).toBeNull();

    const unvalidated = validationWarning("unvalidated", "No validation metrics recorded in the repository.");
    expect(unvalidated).toContain("not out-of-fold validated");
    expect(unvalidated).toContain("No validation metrics recorded");
    expect(validationScopeNote("unvalidated", "No validation metrics recorded.")).toBeNull();
  });

  it("renders scope caveats, warnings and policy notices with distinct labels", () => {
    render(
      <div>
        <ValidationScopeNotice note="Grouped OOF only; no independent holdout." />
        <ValidationWarningsNotice warnings={["The active model failed its held-out validation."]} />
        <PolicyNotice adjustment="downgraded from MALICIOUS/CRITICAL: no concrete artefact" />
      </div>,
    );
    expect(screen.getByText("Validation scope")).toBeInTheDocument();
    expect(screen.getByText("Grouped OOF only; no independent holdout.")).toBeInTheDocument();
    expect(screen.getByText("Model validation warning")).toBeInTheDocument();
    expect(screen.getByText("The active model failed its held-out validation.")).toBeInTheDocument();
    expect(screen.getByText("Policy notice · corroboration rule")).toBeInTheDocument();
    expect(screen.getByText("downgraded from MALICIOUS/CRITICAL: no concrete artefact")).toBeInTheDocument();
    expect(screen.getByText(/not a model load or scoring error/i)).toBeInTheDocument();
  });
});

describe("3D knowledge graph provenance labels", () => {
  it("labels historical model links and dataset links without claiming a run trained a model", () => {
    expect(graphLinkLabel("recorded_model_link")).toContain("historical/unverified");
    expect(graphLinkLabel("uses_dataset")).toBe("uses scoring model dataset");
    expect(
      graphLinkDescription({
        source: "run:4",
        target: "model:10",
        kind: "recorded_model_link",
        provenance: "historical_unverified",
      }),
    ).toMatch(/recorded attribution/i);
  });

  it("explains policy-adjusted verdicts such as risk 92.4 with SUSPICIOUS", () => {
    const explanation = runPolicyExplanation({
      verdict: "SUSPICIOUS",
      raw_verdict: "MALICIOUS",
      policy_adjustment: "downgraded from MALICIOUS/CRITICAL: no concrete artefact",
    });
    expect(explanation).toContain("Raw model verdict MALICIOUS");
    expect(explanation).toContain("adjusted to SUSPICIOUS");
    expect(explanation).toContain("no concrete artefact");
    expect(runPolicyExplanation({ verdict: "BENIGN", raw_verdict: "BENIGN", policy_adjustment: null })).toBeNull();
  });
});

describe("Machine Test process breakdown", () => {
  it("parses new explicit scored/unscored process metadata", () => {
    const data = {
      processes_scanned: 5,
      processes_with_command_line: 3,
      processes_scored: 3,
      processes_without_command_line: 2,
      processes_not_scored: 2,
      unscored_breakdown: { no_command_line: 2 },
      flagged_count: 1,
      flagged: [
        {
          process_id: 100,
          name: "powershell.exe",
          verdict: "SUSPICIOUS",
          risk: 67.5,
          probability: 0.675,
          flags: [{ severity: "high", label: "Encoded command" }],
          command: "powershell.exe -enc AAAA",
        },
      ],
    };
    const breakdown = cmdlineProcessBreakdown(data);
    expect(breakdown).toEqual({
      scanned: 5,
      scored: 3,
      notScored: 2,
      withCommandLine: 3,
      withoutCommandLine: 2,
      otherUnscored: 0,
      flagged: 1,
    });
    expect(cmdlineUnscoredReasons(data, breakdown)).toEqual([{ reason: "no command line", count: 2 }]);
    const rows = flaggedProcessRows(data);
    expect(rows[0].name).toBe("powershell.exe");
    expect(rows[0].flags).toEqual(["high: Encoded command"]);
  });

  it("stays compatible with older saved reports that lack explicit unscored fields", () => {
    const rows = [
      ...Array.from({ length: 3 }, (_, index) => ({
        process_id: 100 + index,
        name: "cmd.exe",
        command: "cmd /c whoami",
        verdict: "BENIGN",
        risk: 10,
      })),
      ...Array.from({ length: 2 }, (_, index) => ({
        process_id: 400 + index,
        name: "System",
        command: "",
        verdict: null,
        risk: null,
      })),
    ];
    const breakdown = cmdlineProcessBreakdown({
      processes_scanned: 5,
      processes_with_command_line: 3,
      processes: rows,
      flagged_count: 0,
      flagged: [],
    });
    expect(breakdown.scanned).toBe(5);
    expect(breakdown.scored).toBe(3);
    expect(breakdown.notScored).toBe(2);
    expect(breakdown.withoutCommandLine).toBe(2);
    expect(breakdown.otherUnscored).toBe(0);
    expect(cmdlineUnscoredReasons({}, breakdown)).toEqual([{ reason: "no command line", count: 2 }]);
  });

  it("distinguishes model-unavailable rows from no-command-line rows", () => {
    const data = {
      processes_scanned: 1,
      processes_scored: 0,
      processes_without_command_line: 0,
      processes_not_scored: 1,
      unscored_breakdown: { model_unavailable: 1 },
      flagged_count: 0,
    };
    const breakdown = cmdlineProcessBreakdown(data);
    expect(breakdown.withoutCommandLine).toBe(0);
    expect(breakdown.otherUnscored).toBe(1);
    expect(cmdlineUnscoredReasons(data, breakdown)).toEqual([{ reason: "model unavailable", count: 1 }]);
  });
});

describe("Test Bench null score presentation", () => {
  function capture(overrides: Partial<TestCaptureResult>): TestCaptureResult {
    return {
      capture: "capture",
      engine: "eventlog",
      verdict: "BENIGN",
      risk: 10,
      probability: 0.1,
      ...overrides,
    };
  }

  it("summarizes unscored captures explicitly instead of treating null as benign", () => {
    const captures = [
      capture({ capture: "scored-benign" }),
      capture({ capture: "scored-malicious", verdict: "MALICIOUS", risk: 91, probability: 0.91, label: 1 }),
      capture({
        capture: "missing-features",
        verdict: null as unknown as TestCaptureResult["verdict"],
        risk: null,
        probability: null,
        label: 0,
        warnings: ["Event Log feature payload is missing for this capture."],
      }),
    ];
    const summary = summarizeCaptures(captures);
    expect(summary.total).toBe(3);
    expect(summary.scored).toBe(2);
    expect(summary.unscored).toBe(1);
    expect(summary.labelled).toBe(2);
    expect(summary.unscoredNames).toEqual(["missing-features"]);
    expect(isCaptureScored(captures[2])).toBe(false);
    expect(unscoredCaptureNotice(captures)).toContain("1 of 3 captures were not scored");
    expect(unscoredCaptureNotice([captures[0]])).toBeNull();
    expect(captureUnscoredDetail(captures[2])).toContain("feature payload is missing");
    expect(captureUnscoredDetail({ warnings: [] })).toContain("no verdict or risk score");
  });
});
