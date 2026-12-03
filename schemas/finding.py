from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel


class FindingEvidenceResponse(BaseModel):
    id: str
    test_id: str
    request_method: str
    request_url: str
    actual_observation: str
    validation_outcome: str


class FindingResponse(BaseModel):
    id: str
    audit_id: str
    title: str
    category: str
    severity: str
    confidence: str
    status: str
    description: str
    remediation: Optional[str] = None
    affected_url: str
    created_at: datetime
    evidences: List[FindingEvidenceResponse] = []
