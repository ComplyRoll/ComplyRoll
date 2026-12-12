"""Source adapters and hardened ingestion entry points."""

from .base import (
    AdapterOutput,
    ArtifactProvenance,
    ControlMapping,
    DiagnosticLevel,
    IngestDiagnostic,
    IngestResult,
    SourceAdapter,
)
from .cyclonedx import CYCLONEDX_PARSER_VERSION, CycloneDxAdapter
from .failures import (
    DETECTION_FAILURE_SOURCE_TYPE,
    FAILURE_DIAGNOSTIC_CAP,
    FailureClass,
    FailureClassification,
    UnmintableReason,
    classify_ingest,
    failure_diagnostics,
    system_observation_for,
)
from .hdf import HDF_PARSER_VERSION, HdfAdapter
from .ocsf import OCSF_PARSER_VERSION, ProwlerOcsfAdapter
from .safeio import DEFAULT_LIMITS, IngestLimits, InputLimitError, UnsafeXmlError
from .sarif import SARIF_PARSER_VERSION, SarifAdapter
from .stig import (
    CciControlMap,
    CciMapResult,
    CklAdapter,
    CklbAdapter,
    XccdfAdapter,
    ingest_stig_artifact,
    load_cci_control_map,
)

__all__ = [
    "AdapterOutput",
    "ArtifactProvenance",
    "CciControlMap",
    "CciMapResult",
    "CklAdapter",
    "CklbAdapter",
    "ControlMapping",
    "CYCLONEDX_PARSER_VERSION",
    "CycloneDxAdapter",
    "DEFAULT_LIMITS",
    "DETECTION_FAILURE_SOURCE_TYPE",
    "DiagnosticLevel",
    "FAILURE_DIAGNOSTIC_CAP",
    "FailureClass",
    "FailureClassification",
    "HDF_PARSER_VERSION",
    "HdfAdapter",
    "IngestDiagnostic",
    "IngestLimits",
    "IngestResult",
    "InputLimitError",
    "OCSF_PARSER_VERSION",
    "ProwlerOcsfAdapter",
    "SARIF_PARSER_VERSION",
    "SarifAdapter",
    "SourceAdapter",
    "UnmintableReason",
    "UnsafeXmlError",
    "XccdfAdapter",
    "classify_ingest",
    "failure_diagnostics",
    "ingest_stig_artifact",
    "load_cci_control_map",
    "system_observation_for",
]
