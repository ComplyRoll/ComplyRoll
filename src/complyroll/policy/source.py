"""Validation and loading for pinned FedRAMP rule-source manifests and snapshots."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Any

from complyroll.jsonsource import parse_json_source

MAX_RULE_SOURCE_BYTES = 8 * 1024 * 1024
MAX_RULE_SOURCE_DEPTH = 128
MAX_RULE_SOURCE_VALUES = 500_000


class PolicySourceError(ValueError):
    """Base error for an invalid or unverifiable policy source."""


class PolicySourceIntegrityError(PolicySourceError):
    """A policy snapshot did not match its pinned manifest."""


def _require_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_sha256(value: Any, field_name: str) -> str:
    digest = _require_text(value, field_name).lower()
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise ValueError(f"{field_name} must be a SHA-256 digest")
    return digest


def _require_relative_path(value: Any, field_name: str) -> str:
    text = _require_text(value, field_name)
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts or path == PurePosixPath("."):
        raise ValueError(f"{field_name} must be a repository-relative path")
    return text


@dataclass(frozen=True, slots=True)
class RuleSourceManifest:
    manifest_version: str
    repository: str
    commit: str
    retrieved_at: datetime
    dataset_path: str
    dataset_version: str
    dataset_last_updated: str
    dataset_sha256: str
    schema_path: str
    schema_id: str
    schema_draft: str
    schema_sha256: str
    # The release baseline the dataset states in `info.meta.baseline` (`CR26`), or None for a
    # dataset that states none. Upstream names a release `<baseline>.v<version>`.
    dataset_baseline: str | None = None

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> RuleSourceManifest:
        retrieved_text = _require_text(value.get("retrieved_at"), "retrieved_at")
        if retrieved_text.endswith("Z"):
            retrieved_text = f"{retrieved_text[:-1]}+00:00"
        try:
            retrieved_at = datetime.fromisoformat(retrieved_text)
        except ValueError as exc:
            raise ValueError("retrieved_at must be an ISO 8601 timestamp") from exc
        if retrieved_at.tzinfo is None or retrieved_at.utcoffset() is None:
            raise ValueError("retrieved_at must include a timezone")

        commit = _require_text(value.get("commit"), "commit").lower()
        if len(commit) != 40 or any(character not in "0123456789abcdef" for character in commit):
            raise ValueError("commit must be a full 40-character Git commit")

        return cls(
            manifest_version=_require_text(value.get("manifest_version"), "manifest_version"),
            repository=_require_text(value.get("repository"), "repository"),
            commit=commit,
            retrieved_at=retrieved_at,
            dataset_path=_require_relative_path(value.get("dataset_path"), "dataset_path"),
            dataset_version=_require_text(value.get("dataset_version"), "dataset_version"),
            dataset_last_updated=_require_text(
                value.get("dataset_last_updated"), "dataset_last_updated"
            ),
            dataset_sha256=_require_sha256(value.get("dataset_sha256"), "dataset_sha256"),
            schema_path=_require_relative_path(value.get("schema_path"), "schema_path"),
            schema_id=_require_text(value.get("schema_id"), "schema_id"),
            schema_draft=_require_text(value.get("schema_draft"), "schema_draft"),
            schema_sha256=_require_sha256(value.get("schema_sha256"), "schema_sha256"),
            # Absent means the dataset states no baseline; a null or blank one is malformed.
            dataset_baseline=(
                _require_text(value["dataset_baseline"], "dataset_baseline")
                if "dataset_baseline" in value
                else None
            ),
        )

    def to_dict(self) -> dict[str, str]:
        baseline = (
            {} if self.dataset_baseline is None else {"dataset_baseline": self.dataset_baseline}
        )
        return {
            "manifest_version": self.manifest_version,
            "repository": self.repository,
            "commit": self.commit,
            "retrieved_at": self.retrieved_at.isoformat(),
            "dataset_path": self.dataset_path,
            **baseline,
            "dataset_version": self.dataset_version,
            "dataset_last_updated": self.dataset_last_updated,
            "dataset_sha256": self.dataset_sha256,
            "schema_path": self.schema_path,
            "schema_id": self.schema_id,
            "schema_draft": self.schema_draft,
            "schema_sha256": self.schema_sha256,
        }


@dataclass(frozen=True, slots=True)
class RuleSourceSnapshot:
    """A digest-verified official rules dataset and its provenance."""

    manifest: RuleSourceManifest
    content_sha256: str
    _content: bytes

    @property
    def data(self) -> dict[str, Any]:
        """Return a defensive copy so callers cannot mutate verified policy content."""

        value = _parse_json_bounded(self._content)
        if not isinstance(value, dict):  # Already established when the snapshot was loaded.
            raise AssertionError("verified rule source no longer contains an object")
        return value


def load_rule_source_snapshot(
    path: Path,
    manifest: RuleSourceManifest | None = None,
) -> RuleSourceSnapshot:
    """Load and verify a local rules snapshot against an immutable manifest."""

    selected_manifest = manifest or load_bundled_rule_source_manifest()
    size = path.stat().st_size
    if size > MAX_RULE_SOURCE_BYTES:
        raise PolicySourceError(
            f"rule source is {size} bytes; maximum is {MAX_RULE_SOURCE_BYTES} bytes"
        )
    content = path.read_bytes()
    if len(content) > MAX_RULE_SOURCE_BYTES:
        raise PolicySourceError(
            f"rule source is {len(content)} bytes; maximum is {MAX_RULE_SOURCE_BYTES} bytes"
        )
    return _snapshot_from_bytes(content, selected_manifest)


def load_bundled_rule_source_snapshot() -> RuleSourceSnapshot:
    """Load the offline rules snapshot bundled at the manifest's exact commit."""

    manifest = load_bundled_rule_source_manifest()
    resource = files("complyroll").joinpath("data").joinpath(manifest.dataset_path)
    content = resource.read_bytes()
    if len(content) > MAX_RULE_SOURCE_BYTES:
        raise PolicySourceError(
            f"bundled rule source exceeds the {MAX_RULE_SOURCE_BYTES}-byte limit"
        )
    return _snapshot_from_bytes(content, manifest)


def load_bundled_rule_source_manifest() -> RuleSourceManifest:
    resource = files("complyroll").joinpath("data/fedramp-rules-source.json")
    value = json.loads(resource.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("rule-source manifest must contain a JSON object")
    return RuleSourceManifest.from_dict(value)


def _snapshot_from_bytes(
    content: bytes,
    manifest: RuleSourceManifest,
) -> RuleSourceSnapshot:
    digest = hashlib.sha256(content).hexdigest()
    if digest != manifest.dataset_sha256:
        raise PolicySourceIntegrityError(
            "rule-source SHA-256 does not match the pinned manifest: "
            f"expected {manifest.dataset_sha256}, got {digest}"
        )

    value = _parse_json_bounded(content)
    if not isinstance(value, dict):
        raise PolicySourceError("rule source must contain a JSON object")
    info = value.get("info")
    if not isinstance(info, dict):
        raise PolicySourceError("rule source is missing the info object")
    if info.get("version") != manifest.dataset_version:
        raise PolicySourceIntegrityError("rule-source version does not match the pinned manifest")
    if info.get("last_updated") != manifest.dataset_last_updated:
        raise PolicySourceIntegrityError(
            "rule-source last_updated does not match the pinned manifest"
        )
    if _stated_baseline(info) != manifest.dataset_baseline:
        raise PolicySourceIntegrityError("rule-source baseline does not match the pinned manifest")
    if not isinstance(value.get("FRR"), dict):
        raise PolicySourceError("rule source is missing the FRR rule collection")

    return RuleSourceSnapshot(
        manifest=manifest,
        content_sha256=digest,
        _content=content,
    )


def _stated_baseline(info: dict[str, Any]) -> str | None:
    """Return the baseline a dataset states in `info.meta.baseline`, or None when it states none.

    Absent is not null: a `meta` that is not an object, or a baseline that is not non-blank
    text, is a malformed dataset and never read as "states none".
    """

    if "meta" not in info:
        return None
    meta = info["meta"]
    if not isinstance(meta, dict):
        raise PolicySourceError("rule source info.meta must be an object")
    if "baseline" not in meta:
        return None
    baseline = meta["baseline"]
    if not isinstance(baseline, str) or not baseline.strip():
        raise PolicySourceError("rule source info.meta.baseline must be non-blank text")
    return baseline


def _parse_json_bounded(content: bytes) -> Any:
    return parse_json_source(
        content,
        subject="rule source",
        error=PolicySourceError,
        max_values=MAX_RULE_SOURCE_VALUES,
        max_depth=MAX_RULE_SOURCE_DEPTH,
    )
