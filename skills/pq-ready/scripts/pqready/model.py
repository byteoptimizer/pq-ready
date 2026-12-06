"""Shared data types: findings, rule metadata and inventory facts."""

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

TIERS = ("high", "medium", "low", "info")
TIER_RANK = {t: i for i, t in enumerate(TIERS)}  # lower is more severe

TIER_MEANING = {
    "high": "Harvest now, decrypt later exposure, or a setting that blocks hybrid key exchange.",
    "medium": "Classical signatures and key pairs to plan for; not exposed to harvest now, decrypt later.",
    "low": "Legacy crypto hygiene, or a setting that needs a closer look.",
    "info": "Inventory only: versions, post-quantum algorithms already present.",
}


@dataclass
class RuleInfo:
    id: str
    tier: str
    category: str
    title: str
    reason: str
    fix: str
    ref: str


RULE_INFO: Dict[str, RuleInfo] = {}


def define(id: str, tier: str, category: str, title: str, reason: str, fix: str, ref: str) -> RuleInfo:
    info = RuleInfo(id, tier, category, title, reason, fix, ref)
    RULE_INFO[id] = info
    return info


@dataclass
class Finding:
    rule_id: str
    tier: str
    category: str
    algorithm: str
    title: str
    reason: str
    fix: str
    ref: str
    path: str
    line: int
    snippet: str = ""
    detail: str = ""
    context: str = "code"  # "code" or "test"
    suppressed: Optional[str] = None  # justification text when suppressed in source
    baseline_state: str = "new"  # "new" or "unchanged"
    fingerprint: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class Fact:
    """A version or component the scanner identified, for the inventory and CBOM."""
    kind: str  # "runtime", "library", "tls-library", "image"
    name: str
    version: str
    path: str
    line: int
    hybrid_tls: str = "unknown"  # "yes", "no", "unknown", "n/a"
    note: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class Unchecked:
    """Something the scanner saw but could not decide. Shown, never dropped."""
    path: str
    line: int
    what: str
    why: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class FileResult:
    findings: List[Finding] = field(default_factory=list)
    facts: List[Fact] = field(default_factory=list)
    unchecked: List[Unchecked] = field(default_factory=list)


def hit(rule_id: str, path: str, line: int, algorithm: str = "", detail: str = "", tier: Optional[str] = None,
        reason: Optional[str] = None, fix: Optional[str] = None, title: Optional[str] = None) -> Finding:
    info = RULE_INFO[rule_id]
    return Finding(
        rule_id=rule_id,
        tier=tier or info.tier,
        category=info.category,
        algorithm=algorithm or ("TLS" if info.category == "tls-config" else ""),
        title=title or info.title,
        reason=reason or info.reason,
        fix=fix or info.fix,
        ref=info.ref,
        path=path,
        line=line,
        detail=detail,
    )
