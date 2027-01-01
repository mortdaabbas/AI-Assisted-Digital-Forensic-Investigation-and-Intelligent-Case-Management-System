"""Command-line inference using the same ten features used in training."""
from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
import re
from typing import Any

import pandas as pd
import xgboost as xgb


class CommandLineEngine:
    FEATURE_NAMES = [
        "length", "entropy", "special_ratio", "token_hits", "upper_ratio", "has_b64",
        "is_system32_binary", "references_user_writable_dir",
        "has_script_extension_arg", "arg_count",
    ]
    # Behaviour is matched on argv tokens, never on substrings of a path: a file
    # called Hidden.kdbx is a password database, not a hidden window.
    TOKEN_RE = re.compile(r'"[^"]*"|\S+')
    SPECIAL_CHARS = set("$;\x60|^&[](){}+=!@#%*<>")
    SCRIPT_EXTENSIONS = (".py", ".ps1", ".vbs", ".bat", ".cmd", ".js", ".hta", ".dll")
    FLAG_RE = re.compile(
        r"(?i)^-(encodedcommand|enc|e|nop|noprofile|exec|executionpolicy|windowstyle|w|bypass|urlcache)\b"
    )
    KEYWORD_RE = re.compile(
        r"(?i)\b(iex|invoke-expression|downloadstring|frombase64string|webclient|downloadfile|reflection|start-process)\b"
    )
    HIDDEN_RE = re.compile(r"(?i)(?:^|[\s\"'])-w(?:indowstyle)?[\s\"']+hidden\b")
    SCRIPT_URI_RE = re.compile(r"(?i)^(java|vb)script:")
    LOLBIN_RE = re.compile(r"(?i)^(rundll32|regsvr32|mshta|bitsadmin|certutil)(\.exe)?$")
    PURE_PATH_RE = re.compile(r"(?i)^(\"?[a-z]:\\|\\\\|%systemroot%|\?\?\\)")
    USER_WRITABLE_MARKERS = (
        "\\users\\", "\\temp\\", "\\appdata\\", "\\desktop\\", "\\downloads\\", "\\public\\",
    )
    SYSTEM_MARKERS = (
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\system32\\",
        "%systemroot%", "\\systemroot\\",
    )
    BASE64_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
    ENC_FLAG_RE = re.compile(r"(?i)^\S*powershell(\.exe)?\s.*\s-enc\b")

    def __init__(self, model_path: Path | None = None):
        path = model_path or Path(__file__).resolve().parent.parent / "models" / "xgboost_cmdline_model.json"
        if not path.exists():
            raise FileNotFoundError(f"Command-line model not found: {path}")
        self.model = xgb.XGBClassifier()
        self.model.load_model(path)
        model_features = self.model.get_booster().feature_names
        if model_features and model_features != self.FEATURE_NAMES:
            raise ValueError(
                "Command-line model feature schema mismatch. Run scripts/train_cmdline_xgb.py."
            )

    @staticmethod
    def calculate_entropy(text: str) -> float:
        if not text:
            return 0.0
        return -sum(
            (count / len(text)) * math.log2(count / len(text))
            for count in Counter(text).values()
        )

    @classmethod
    def tokenize(cls, text: str) -> list[str]:
        return [raw.strip('"') for raw in cls.TOKEN_RE.findall(text or "") if raw.strip('"')]

    @classmethod
    def leaf(cls, token: str) -> str:
        return re.split(r"[\\/]", token.strip('"'))[-1].lower()

    @classmethod
    def is_pure_path(cls, token: str) -> bool:
        """A filesystem location: never a source of behavioural evidence."""
        return bool(cls.PURE_PATH_RE.match(token)) and " " not in token.strip('"')

    @classmethod
    def behaviour_evidence(cls, tokens: list[str]) -> list[str]:
        """Return the behavioural categories present in the argument list."""
        evidence: list[str] = []
        seen: set[str] = set()

        def add(item: str) -> None:
            if item not in seen:
                seen.add(item)
                evidence.append(item)

        for token in tokens[1:]:
            if token.startswith("--") or cls.is_pure_path(token):
                continue
            low = token.lower()
            if cls.FLAG_RE.match(low) or cls.HIDDEN_RE.search(token):
                add("hidden-or-bypass-flag" if cls.HIDDEN_RE.search(token) else "encoded-or-policy-flag")
            if cls.KEYWORD_RE.search(token):
                add("download-or-execute-keyword")
            if cls.SCRIPT_URI_RE.match(low):
                add("script-uri")
            if cls.LOLBIN_RE.match(cls.leaf(token)):
                add("lolbin")
        if tokens and cls.LOLBIN_RE.match(cls.leaf(tokens[0])):
            add("lolbin")
        return evidence

    @classmethod
    def has_encoded_payload(cls, text: str, arguments: list[str]) -> int:
        """Encoded payloads are standalone base64 arguments, not values of --flags.

        Chromium passes long base64 blobs inside --gpu-preferences=..., which are not
        evidence of anything; an -EncodedCommand payload always stands alone.
        """
        if cls.ENC_FLAG_RE.match(text):
            return 1
        for token in arguments:
            if token.startswith("--") or "=" in token or cls.is_pure_path(token):
                continue
            if cls.BASE64_RE.fullmatch(token):
                return 1
        return 0

    @classmethod
    def extract_features(cls, text: str) -> pd.DataFrame:
        text = text or ""
        tokens = cls.tokenize(text)
        argv0 = tokens[0].lower() if tokens else ""
        arguments = tokens[1:]
        length = len(text)
        counts = Counter(text)
        entropy = (
            -sum((count / length) * math.log2(count / length)
                 for count in counts.values())
            if length else 0.0
        )
        values = [
            length,
            entropy,
            sum(count for char, count in counts.items()
                if char in cls.SPECIAL_CHARS) / length if length else 0.0,
            len(cls.behaviour_evidence(tokens)),
            sum(count for char, count in counts.items()
                if char.isupper()) / length if length else 0.0,
            cls.has_encoded_payload(text, arguments),
            int(any(marker in argv0 for marker in cls.SYSTEM_MARKERS)),
            int(any(marker in token.lower() for token in arguments for marker in cls.USER_WRITABLE_MARKERS)),
            int(any(cls.leaf(token).endswith(cls.SCRIPT_EXTENSIONS) for token in arguments)),
            len(tokens),
        ]
        return pd.DataFrame([values], columns=cls.FEATURE_NAMES)

    def analyze_command(self, cmdline: str) -> dict[str, Any]:
        command = (cmdline or "").strip()
        features = self.extract_features(command)
        probability = float(self.model.predict_proba(features)[0][1]) if command else 0.0
        if probability >= 0.80:
            verdict, threat_level = "MALICIOUS", "CRITICAL"
        elif probability >= 0.55:
            verdict, threat_level = "SUSPICIOUS", "ELEVATED"
        else:
            verdict, threat_level = "BENIGN", "LOW"
        return {
            "verdict": verdict,
            "threat_level": threat_level,
            "malicious_probability": round(probability, 4),
            "confidence_score": round(probability * 100, 2),
            "matched_tokens": self.behaviour_evidence(self.tokenize(command)),
            "metrics": {
                name: round(float(features[name].iloc[0]), 4)
                for name in self.FEATURE_NAMES
            },
        }

    def analyze_process_record(self, pid: int, process_name: str, args: str) -> dict[str, Any]:
        return {
            "pid": pid,
            "process_name": process_name,
            "command_line": args,
            "analysis": self.analyze_command(args),
        }
