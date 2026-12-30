"""MergeLease: Multi-Agent Symbol Lock, Semantic Conflict Detector."""

from __future__ import annotations

__version__ = "1.1.0"

from merge_lease.store import LeaseStore, PathSecurityError
from merge_lease.symbols import (
    FileAnalysis,
    ParamSpec,
    RepoGraph,
    SymbolInfo,
    analyze_file,
    build_repo_graph,
    compute_blast_radius,
)
from merge_lease.conflicts import (
    ConflictFinding,
    check_semantic_conflicts,
)

__all__ = [
    "__version__",
    "ConflictFinding",
    "FileAnalysis",
    "LeaseStore",
    "ParamSpec",
    "PathSecurityError",
    "RepoGraph",
    "SymbolInfo",
    "analyze_file",
    "build_repo_graph",
    "check_semantic_conflicts",
    "compute_blast_radius",
]
