"""SQLAlchemy ORM model registry for Alembic metadata discovery."""

from app.models.assets import Asset, AssetRelationship, AuthorizationScope, SoftwareInventory
from app.models.detection import DetectionRule, SecurityAlert
from app.models.enterprise_ops import (
    EndpointAgentRecord,
    ExternalExposureRecord,
    SecurityConfigBaseline,
)
from app.models.expansion import (
    ApiEndpointInventory,
    ChainOfCustodyEvent,
    CloudResourcePosture,
    DlpPolicyEvent,
    ForensicCase,
    VendorRiskRecord,
)
from app.models.governance import AutomationPlaybook, ComplianceControl, PlaybookExecution
from app.models.iam import (
    AuditLog,
    MFABackupCode,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserSession,
)
from app.models.incidents import Incident, IncidentEvidence, IncidentTask, IncidentTimelineEntry
from app.models.intelligence import SecurityRecommendation, ThreatInvestigation
from app.models.logs import LogSource, SecurityEvent
from app.models.malware import FileAnalysisRecord, YaraRule
from app.models.ml_analytics import AnomalyDetectionResult, MLModelEvaluation
from app.models.network import NetworkFlowEvent
from app.models.operations_suite import (
    AwarenessCampaign,
    DisasterRecoveryPlan,
    IncidentCostRecord,
    KnowledgeArticle,
    SecurityPolicy,
    ThreatHuntQuery,
    TrainingCompletion,
)
from app.models.organization import Organization, PasswordPolicy
from app.models.threat_intel import IndicatorRelationship, ThreatIndicator
from app.models.vulnerabilities import AssetVulnerability, Vulnerability

__all__ = [
    "AnomalyDetectionResult",
    "ApiEndpointInventory",
    "Asset",
    "AssetRelationship",
    "AssetVulnerability",
    "AuditLog",
    "AuthorizationScope",
    "AutomationPlaybook",
    "AwarenessCampaign",
    "ChainOfCustodyEvent",
    "CloudResourcePosture",
    "ComplianceControl",
    "DetectionRule",
    "DisasterRecoveryPlan",
    "DlpPolicyEvent",
    "EndpointAgentRecord",
    "ExternalExposureRecord",
    "FileAnalysisRecord",
    "ForensicCase",
    "Incident",
    "IncidentCostRecord",
    "IncidentEvidence",
    "IncidentTask",
    "IncidentTimelineEntry",
    "IndicatorRelationship",
    "KnowledgeArticle",
    "LogSource",
    "MFABackupCode",
    "MLModelEvaluation",
    "NetworkFlowEvent",
    "Organization",
    "PasswordPolicy",
    "Permission",
    "PlaybookExecution",
    "Role",
    "RolePermission",
    "SecurityAlert",
    "SecurityConfigBaseline",
    "SecurityEvent",
    "SecurityPolicy",
    "SecurityRecommendation",
    "SoftwareInventory",
    "ThreatHuntQuery",
    "ThreatIndicator",
    "ThreatInvestigation",
    "TrainingCompletion",
    "User",
    "UserRole",
    "UserSession",
    "VendorRiskRecord",
    "Vulnerability",
    "YaraRule",
]
