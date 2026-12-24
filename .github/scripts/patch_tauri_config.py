#!/usr/bin/env python3
"""Patch tauri.conf.json for a signed release build.

- Replaces the placeholder updater public key with the real Tauri updater
  public key (also used to verify Sync Data Pack manifests).
- Optionally adds the frozen Python engine sidecar folder and the bundled
  model artifact folder to the bundled resources.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path


class ConfigPatchError(RuntimeError):
    pass


def validate_updater_pubkey(value: str) -> str:
    text = value.strip()
    if not text:
        raise ConfigPatchError("Updater public key is empty.")
    if "REPLACE_WITH" in text:
        raise ConfigPatchError("Updater public key is still a placeholder.")
    try:
        decoded = base64.b64decode(text, validate=True).decode("utf-8")
    except Exception as error:  # noqa: BLE001
        raise ConfigPatchError(f"Updater public key is not base64-encoded UTF-8 minisign text: {error}") from error
    if "untrusted comment:" not in decoded or "minisign public key" not in decoded:
        raise ConfigPatchError("Updater public key does not look like a Tauri/minisign public key.")
    return text


def _append_resource(config: dict, relative: str) -> None:
    bundle = config.setdefault("bundle", {})
    resources = bundle.get("resources")
    if resources is None:
        resources = []
        bundle["resources"] = resources
    if not isinstance(resources, list):
        raise ConfigPatchError("bundle.resources must be a list in tauri.conf.json")
    normalized = relative.replace("\\", "/")
    if normalized not in resources:
        resources.append(normalized)


def patch_config(
    config_path: Path,
    pubkey: str,
    engine_resource: str | None = None,
    require_engine_file: bool = False,
    models_resource: str | None = None,
    require_models_files: bool = False,
) -> dict:
    if not config_path.is_file():
        raise ConfigPatchError(f"Tauri config not found: {config_path}")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    key = validate_updater_pubkey(pubkey)
    plugins = config.setdefault("plugins", {})
    updater = plugins.setdefault("updater", {})
    updater["pubkey"] = key
    config_dir = config_path.parent

    if engine_resource:
        engine_path = (config_dir / engine_resource).resolve()
        if require_engine_file:
            if not engine_path.exists():
                raise ConfigPatchError(f"Frozen sidecar resource not found: {engine_path}")
            if engine_path.is_dir():
                if not any(
                    (engine_path / name).is_file()
                    for name in ("forensic-engine.exe", "forensic-engine", "engine-sidecar.exe")
                ):
                    raise ConfigPatchError(
                        f"Frozen sidecar executable not found inside {engine_path}"
                    )
                if not (engine_path / "_internal").is_dir():
                    raise ConfigPatchError(
                        f"Frozen one-folder sidecar is missing _internal/ under {engine_path}"
                    )
        _append_resource(config, engine_resource)

    if models_resource:
        models_path = (config_dir / models_resource).resolve()
        if require_models_files:
            if not models_path.is_dir():
                raise ConfigPatchError(f"Bundled model resource directory not found: {models_path}")
            model_files = sorted(
                child for child in models_path.iterdir()
                if child.is_file() and child.suffix.lower() == ".json"
            )
            if not model_files:
                raise ConfigPatchError(f"No bundled model JSON files found inside {models_path}")
        _append_resource(config, models_resource)

    config_path.write_text(
        json.dumps(config, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--pubkey", default="")
    parser.add_argument("--pubkey-file", type=Path)
    parser.add_argument("--engine-resource")
    parser.add_argument("--require-engine-file", action="store_true")
    parser.add_argument("--models-resource")
    parser.add_argument("--require-models-files", action="store_true")
    args = parser.parse_args(argv)
    try:
        pubkey = args.pubkey
        if args.pubkey_file:
            pubkey = args.pubkey_file.read_text(encoding="utf-8")
        patch_config(
            config_path=args.config,
            pubkey=pubkey,
            engine_resource=args.engine_resource,
            require_engine_file=args.require_engine_file,
            models_resource=args.models_resource,
            require_models_files=args.require_models_files,
        )
        print(f"Patched {args.config}")
        return 0
    except (ConfigPatchError, OSError, json.JSONDecodeError) as error:
        print(f"patch_tauri_config: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
