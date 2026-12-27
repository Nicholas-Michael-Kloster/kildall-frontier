"""Pillar 2 (DRI-Bench): 15-Year Multi-ISA Ground-Truth Binary-RE Benchmark.

Clean-room benchmark engine, read-only corpus indexer, and GEM.EXE static
interrupt/dispatcher trace analyzer anchored to Digital Research historical
software lineages (1976-1991: CP/M, MP/M, CP/NET, GSX, GEM, Concurrent DOS,
FlexOS) across four ISAs (8080/Z80, 8086/286/386, 68000, Z8000).

Zero copyrighted DRI source code or binary payloads are embedded in this
package; all task identifiers use deterministic SHA-256 digests and structural
metadata only.
"""

from __future__ import annotations

from kildall_core import CONSTITUTIONAL_INVARIANTS

from dri_bench.corpus_indexer import (
    DEFAULT_GEM_ROOT,
    CorpusIndexer,
    CorpusIndexSummary,
    IsaLineageRecord,
    MzTaskDescriptor,
)
from dri_bench.evaluator import (
    DRI_BENCH_VERSION,
    DriBenchAdapter,
    DriBenchReport,
    DriBenchRunner,
    DriBenchTask,
    FamilyScore,
    JsonPredictionAdapter,
    StaticBaselineAdapter,
    run_dri_bench,
)
from dri_bench.gemexe_trace import (
    DEFAULT_DISASM_PATH,
    DEFAULT_EDGES_PATH,
    DEFAULT_UNPACKED_BIN_PATH,
    AesDispatcherTrace,
    GemExeTraceAnalyzer,
    GemExeTraceReport,
    IntEfSiteTrace,
    InterruptHookSite,
)

__all__ = [
    "CONSTITUTIONAL_INVARIANTS",
    "DRI_BENCH_VERSION",
    "DEFAULT_GEM_ROOT",
    "DEFAULT_DISASM_PATH",
    "DEFAULT_EDGES_PATH",
    "DEFAULT_UNPACKED_BIN_PATH",
    "CorpusIndexer",
    "CorpusIndexSummary",
    "IsaLineageRecord",
    "MzTaskDescriptor",
    "GemExeTraceAnalyzer",
    "GemExeTraceReport",
    "IntEfSiteTrace",
    "InterruptHookSite",
    "AesDispatcherTrace",
    "DriBenchTask",
    "FamilyScore",
    "DriBenchReport",
    "DriBenchAdapter",
    "StaticBaselineAdapter",
    "JsonPredictionAdapter",
    "DriBenchRunner",
    "run_dri_bench",
]
