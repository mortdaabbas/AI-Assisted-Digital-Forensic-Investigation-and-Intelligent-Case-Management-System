from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ForensicEntity(BaseModel):
    name: str
    entity_type: str  # e.g., "PID", "PROCESS_NAME", "MEMORY_ADDRESS", "FILE_PATH"
    value: str


class ForensicAlert(BaseModel):
    alert_id: str
    case_id: str
    timestamp_utc: datetime = Field(default_factory=datetime.utcnow)
    engine_source: str = "Memory_Engine"
    detection_type: str = "Unsupervised_Outlier"  # iForest / XGBoost
    confidence_score: float  # Normalized anomaly score (0.0 to 1.0)
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    mitre_technique: Optional[str] = "T1055"  # Process Injection default
    title: str
    description: str
    entities: List[ForensicEntity] = []
    raw_evidence: Dict[str, Any] = {}