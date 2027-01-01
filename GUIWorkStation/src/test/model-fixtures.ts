import type { Model } from "@/types";

const DEFAULT_SHA = "d".repeat(64);

/** Build a complete Model row for UI tests; override only the fields under test. */
export function makeModel(overrides: Partial<Model> & Pick<Model, "id" | "engine">): Model {
  const { id, engine, ...rest } = overrides;
  const base: Model = {
    id,
    engine,
    version: `${engine}-model-v1`,
    path: `C:/models/${engine}-${id}.json`,
    sha256: DEFAULT_SHA,
    params: {},
    metrics: {},
    trained_at: "2026-12-20T10:00:00Z",
    created_at: "2026-12-20T10:00:00Z",
    dataset_id: 1,
    dataset_name: "synthetic-fixture",
    dataset_sha256: "e".repeat(64),
    feature_schema_version: "fixture-v1",
    split: {},
    code_commit: "abc123",
    train_rows: 100,
    test_rows: 20,
    manifest_path: null,
    provenance_source: "training_studio",
    provenance_note: null,
    retired_at: null,
    validation_status: "validated_oof",
    validation_note: null,
    registry: null,
    active: true,
    manifest: null,
    artifact_exists: true,
    artifact_sha256_actual: DEFAULT_SHA,
  };
  return { ...base, ...rest, id, engine };
}
