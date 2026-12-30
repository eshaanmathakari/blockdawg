"""Alert and coverage report delivery sinks for BlockDawg Watchdog."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import sys
from typing import TextIO
import urllib.parse
import urllib.request

from .models import CoverageReport, WatchdogAlert, canonical_json, verdict_rank


def _effective_label(alert: WatchdogAlert) -> str:
    return alert.deep.final_label if alert.deep is not None else alert.triage.label


def _effective_score(alert: WatchdogAlert) -> int:
    return alert.deep.final_score if alert.deep is not None else alert.triage.score


def _meets_threshold(alert: WatchdogAlert, min_level: str) -> bool:
    return verdict_rank(_effective_label(alert)) >= verdict_rank(min_level)


def _validate_not_in_git(path: Path) -> None:
    resolved = path.resolve(strict=False)
    for part in resolved.parts:
        if part == ".git":
            raise ValueError(f"Refusing to write alert output inside .git directory: {resolved}")


class JsonlSink:
    """Appends canonical WatchdogAlert and CoverageReport JSON lines to a local file with 0600 mode."""

    def __init__(self, path: str | os.PathLike[str], *, min_level: str = "BENIGN") -> None:
        verdict_rank(min_level)
        self.path = Path(path)
        _validate_not_in_git(self.path)
        self.min_level = min_level

    def _append_line(self, payload: dict[str, object]) -> None:
        _validate_not_in_git(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = canonical_json(payload) + b"\n"
        fd = os.open(
            str(self.path),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            os.write(fd, line)
        finally:
            os.close(fd)

    def emit(self, alert: WatchdogAlert) -> None:
        if not _meets_threshold(alert, self.min_level):
            return
        self._append_line(alert.to_dict())

    def emit_coverage(self, report: CoverageReport) -> None:
        self._append_line({"type": "coverage_report", "coverage": report.to_dict()})


class StdoutSink:
    """Writes compact plain-English summaries or canonical JSON lines to a stream."""

    def __init__(
        self,
        min_level: str = "WATCH",
        *,
        as_json: bool = False,
        stream: TextIO | None = None,
    ) -> None:
        verdict_rank(min_level)
        self.min_level = min_level
        self.as_json = as_json
        self.stream = stream if stream is not None else sys.stdout

    def format_summary(self, alert: WatchdogAlert) -> str:
        label = _effective_label(alert)
        score = _effective_score(alert)
        dep = alert.deployment
        protocols = (
            alert.deep.target_protocols
            if alert.deep is not None and alert.deep.target_protocols
            else alert.triage.matched_protocols
        )
        proto_str = ",".join(p.get("name", "unknown") for p in protocols) if protocols else "none"
        if alert.deep is not None:
            stage = f"contextual:{alert.deep.verification_mode}"
            vectors = alert.deep.attack_vectors or alert.triage.attack_vectors
        else:
            stage = "triage"
            vectors = alert.triage.attack_vectors
        vec_str = ",".join(str(v.get("vector", "unknown")) for v in vectors) if vectors else "none"
        return (
            f"[{label}] score={score} ({stage}) chain={dep.chain} "
            f"block={dep.block_number} contract={dep.contract_address} "
            f"deployer={dep.deployer} tx={dep.tx_hash} vectors={vec_str} "
            f"protocols={proto_str} sha256={alert.alert_sha256[:12]}"
        )

    def emit(self, alert: WatchdogAlert) -> None:
        if not _meets_threshold(alert, self.min_level):
            return
        if self.as_json:
            text = canonical_json(alert.to_dict()).decode("utf-8")
        else:
            text = self.format_summary(alert)
        self.stream.write(text + "\n")
        self.stream.flush()

    def emit_coverage(self, report: CoverageReport) -> None:
        if self.as_json:
            text = canonical_json({"type": "coverage_report", "coverage": report.to_dict()}).decode("utf-8")
        else:
            text = (
                f"[COVERAGE:{report.coverage_status.upper()}] chain={report.chain} "
                f"observed={report.blocks_observed}/{report.blocks_attempted} "
                f"failed={report.blocks_failed} gaps={len(report.gaps)}"
            )
        self.stream.write(text + "\n")
        self.stream.flush()


def _validate_webhook_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Webhook URL must use https:// scheme, got {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("Webhook URL must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not embed credentials")
    return url


def _default_webhook_post(url: str, payload: bytes, timeout: float) -> int:
    req = urllib.request.Request(
        url=url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "blockdawg-watchdog/2",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(getattr(resp, "status", 200))


class WebhookSink:
    """Delivers WatchdogAlert and degraded CoverageReport payloads over HTTPS with dry-run support."""

    def __init__(
        self,
        url: str,
        *,
        min_level: str = "SUSPICIOUS",
        dry_run: bool = True,
        timeout: float = 10.0,
        poster: Callable[[str, bytes, float], int] | None = None,
    ) -> None:
        verdict_rank(min_level)
        self.url = _validate_webhook_url(url)
        self.min_level = min_level
        self.dry_run = dry_run
        self.timeout = timeout
        self._poster = poster or _default_webhook_post
        self.recorded: list[bytes] = []

    def emit(self, alert: WatchdogAlert) -> None:
        if not _meets_threshold(alert, self.min_level):
            return
        payload = canonical_json(alert.to_dict())
        self.recorded.append(payload)
        if self.dry_run:
            return
        self._poster(self.url, payload, self.timeout)

    def emit_coverage(self, report: CoverageReport) -> None:
        if report.coverage_status == "complete":
            return
        payload = canonical_json({"type": "coverage_warning", "coverage": report.to_dict()})
        self.recorded.append(payload)
        if self.dry_run:
            return
        self._poster(self.url, payload, self.timeout)
