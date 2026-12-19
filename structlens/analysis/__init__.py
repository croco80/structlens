"""Binary, RTTI, VTable, Memory Topology, and Evidence Fusion analyzers."""

from structlens.analysis.fusion_engine import SemanticReconstructor
from structlens.analysis.instruction_semantics import InstructionSemanticsAnalyzer
from structlens.analysis.memory_topology import MemoryTopologyAnalyzer
from structlens.analysis.multi_instance import (
    ConsensusFieldSummary,
    MultiInstanceConsensusAnalyzer,
    MultiInstanceConsensusResult,
    find_instances_by_class_name,
    find_vtable_instances,
)
from structlens.analysis.patch_differ import (
    ParsedHeaderField,
    ParsedHeaderStruct,
    PatchDiffReport,
    PatchFieldDiff,
    diff_header_against_struct,
    parse_cpp_structs,
)
from structlens.analysis.rtti import (
    RTTIResolver,
    demangle_itanium_type,
    demangle_msvc_type,
    sanitize_cpp_identifier,
)
from structlens.analysis.snapshot_differ import SnapshotDiffer, SnapshotDiffResult
from structlens.analysis.vtable_analyzer import VTableAnalyzer

__all__ = [
    "ConsensusFieldSummary",
    "InstructionSemanticsAnalyzer",
    "MemoryTopologyAnalyzer",
    "MultiInstanceConsensusAnalyzer",
    "MultiInstanceConsensusResult",
    "ParsedHeaderField",
    "ParsedHeaderStruct",
    "PatchDiffReport",
    "PatchFieldDiff",
    "RTTIResolver",
    "SemanticReconstructor",
    "SnapshotDiffer",
    "SnapshotDiffResult",
    "VTableAnalyzer",
    "demangle_itanium_type",
    "demangle_msvc_type",
    "diff_header_against_struct",
    "find_instances_by_class_name",
    "find_vtable_instances",
    "parse_cpp_structs",
    "sanitize_cpp_identifier",
]
