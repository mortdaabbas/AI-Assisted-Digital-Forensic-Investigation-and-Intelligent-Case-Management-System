from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class HostWebEntity(BaseModel):
    name: str
    entity_type: str  # e.g., "PREFETCH", "USERASSIST", "BROWSER_URL", "FILE_PATH", "REGISTRY_KEY"
    value: str


class HostWebAlert(BaseModel):
    alert_id: str
    case_id: str
    timestamp_utc: datetime = Field(default_factory=datetime.utcnow)
    engine_source: str = "HostWeb_Engine"
    detection_type: str = "XGBoost_Rule_Fusion"  # XGBoost / IsolationForest / Rule
    confidence_score: float  # Normalized anomaly score (0.0 to 1.0)
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    mitre_technique: Optional[str] = "T1059"  # Command and Scripting Interpreter default
    title: str
    description: str
    entities: List[HostWebEntity] = []
    raw_evidence: Dict[str, Any] = {}
    families_scored: List[str] = []  # execution, file_activity, filesystem, browser
    feature_coverage: Optional[float] = None
