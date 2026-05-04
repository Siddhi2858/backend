from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

class RiskLevel(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

class ScanRequest(BaseModel):
    repo_url: str = Field(..., description="GitHub repository URL to scan")

class ScanResponse(BaseModel):
    scan_id: str
    status: str
    message: str

class VulnerabilityDetail(BaseModel):
    file_name: str
    vulnerability_type: str
    severity: Severity
    explanation: str
    fix_suggestion: str
    line_number: Optional[int] = None
    risk_score: float
    risk_classification: RiskLevel
    code_snippet: Optional[str] = None
    tool: Optional[str] = None  # "semgrep" | "bandit"

class AIAnalysis(BaseModel):
    """LLM-generated explanation block returned alongside raw findings."""
    explanations: List[Dict[str, Any]] = []
    summary: str = ""

class VulnerabilityReport(BaseModel):
    scan_id: str
    repo_url: str
    timestamp: datetime
    total_vulnerabilities: int
    high: int
    medium: int
    low: int
    details: List[VulnerabilityDetail]
    ai_analysis: Optional[AIAnalysis] = None
    summary: str

class ScanStatus(BaseModel):
    scan_id: str
    status: str  # pending, processing, completed, failed
    progress: float = 0.0
    message: str