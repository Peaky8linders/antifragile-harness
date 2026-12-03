"""Fix receipts: a local, append-only record of what the fix loop changed.

Each applied fix (and each starter file written) leaves one JSON line in
``.antifragile-harness/fix-receipts.jsonl`` inside the project: what was done,
to which file, the file's SHA-256 before and after, the gaps it closed and the
score on either side. The sealed dossier includes these lines, so a reviewer
can see how a release got from one state to the next.

Writing receipts is a Team-plan action (:mod:`scanner.licensing`); reading them
back is always possible. Nothing here leaves the machine, and the folder is
never scanned (:data:`scanner.paths.EXCLUDED_PATH_PARTS`).
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

RECEIPTS_DIR = ".antifragile-harness"
RECEIPTS_FILE = "fix-receipts.jsonl"
RECEIPTS_PATH = f"{RECEIPTS_DIR}/{RECEIPTS_FILE}"
_MAX_RECEIPTS_READ = 500
_MAX_RECEIPTS_BYTES = 2 * 1024 * 1024


class FixReceipt(BaseModel):
    """One change the fix loop made and kept."""

    fix_id: str
    title: str
    action: str  # "fix" (a verified real fix) | "scaffold" (a starter file)
    target_path: str
    article: str = ""
    dimension: str = ""
    gaps_closed: list[str] = Field(default_factory=list)
    sha256_before: str = ""  # empty when the file did not exist
    sha256_after: str = ""
    overall_before: float = 0.0
    overall_after: float = 0.0
    applied_at_utc: str = ""
    scanner_version: str = ""

    def one_line(self) -> str:
        """Compact form for the dossier's ``applied_remediations`` list."""
        kind = "fix" if self.action == "fix" else "starter file"
        digest = f", sha256 {self.sha256_after[:12]}" if self.sha256_after else ""
        return f"{self.title} [{kind}: {self.target_path}{digest}] on {self.applied_at_utc[:10]}"


def append_receipts(root: Path | str, receipts: list[FixReceipt]) -> str:
    """Append ``receipts`` to the project's receipt file; return its relative path."""
    folder = Path(root) / RECEIPTS_DIR
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / RECEIPTS_FILE).open("a", encoding="utf-8", newline="\n") as handle:
        for receipt in receipts:
            handle.write(json.dumps(receipt.model_dump(), ensure_ascii=False, sort_keys=True) + "\n")
    return RECEIPTS_PATH


def load_receipts(root: Path | str) -> list[FixReceipt]:
    """Read the project's receipts, oldest first. Unreadable lines are skipped."""
    path = Path(root) / RECEIPTS_DIR / RECEIPTS_FILE
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_RECEIPTS_BYTES:
            return []
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    receipts: list[FixReceipt] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            receipts.append(FixReceipt.model_validate(json.loads(line)))
        except (ValueError, ValidationError):
            continue
    return receipts[-_MAX_RECEIPTS_READ:]


__all__ = ["RECEIPTS_PATH", "FixReceipt", "append_receipts", "load_receipts"]
