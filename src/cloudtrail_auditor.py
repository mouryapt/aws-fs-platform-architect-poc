"""
cloudtrail_auditor.py
=====================
CloudTrail log analysis and compliance audit reporting for AWS Financial Services.

Demonstrates:
- CloudTrail event parsing and classification
- Suspicious activity detection (PCI DSS Req 10.6)
- Root account usage monitoring
- IAM policy change tracking
- Audit report generation
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum
from datetime import datetime, timedelta


class EventSeverity(Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventCategory(Enum):
    IAM_CHANGE = "IAM Change"
    ROOT_ACTIVITY = "Root Account Activity"
    NETWORK_CHANGE = "Network Change"
    S3_ACTIVITY = "S3 Activity"
    LOGIN = "Console Login"
    KEY_ACTIVITY = "KMS/Key Activity"
    CONFIG_CHANGE = "Config Change"
    UNAUTHORISED = "Unauthorised Activity"


@dataclass
class CloudTrailEvent:
    """A parsed CloudTrail event."""
    event_id: str
    event_time: datetime
    event_name: str
    event_source: str
    user_identity_type: str
    user_identity_arn: str
    source_ip: str
    aws_region: str
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    request_parameters: Dict = field(default_factory=dict)

    @property
    def is_root_user(self) -> bool:
        return self.user_identity_type == "Root"

    @property
    def is_failed(self) -> bool:
        return self.error_code is not None and self.error_code != ""

    @property
    def is_iam_event(self) -> bool:
        return self.event_source == "iam.amazonaws.com"

    @property
    def is_cloudtrail_event(self) -> bool:
        return self.event_source == "cloudtrail.amazonaws.com"


@dataclass
class AuditFinding:
    """A security finding from CloudTrail analysis."""
    finding_id: str
    severity: EventSeverity
    category: EventCategory
    title: str
    description: str
    event_id: str
    event_time: datetime
    user_arn: str
    source_ip: str
    remediation: str
    compliance_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity.value,
            "category": self.category.value,
            "title": self.title,
            "description": self.description,
            "event_id": self.event_id,
            "event_time": self.event_time.isoformat(),
            "user_arn": self.user_arn,
            "source_ip": self.source_ip,
            "remediation": self.remediation,
            "compliance_refs": self.compliance_refs,
        }


@dataclass
class AuditReport:
    """CloudTrail compliance audit report."""
    organisation: str
    audit_period_start: datetime
    audit_period_end: datetime
    events_analysed: int
    findings: List[AuditFinding] = field(default_factory=list)

    @property
    def critical_findings(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.severity == EventSeverity.CRITICAL]

    @property
    def high_findings(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.severity == EventSeverity.HIGH]

    @property
    def findings_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    @property
    def findings_by_category(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.category.value] = counts.get(f.category.value, 0) + 1
        return counts

    def summary(self) -> str:
        lines = [
            f"CloudTrail Audit Report: {self.organisation}",
            f"Period: {self.audit_period_start.date()} to {self.audit_period_end.date()}",
            f"Events Analysed: {self.events_analysed}",
            f"Total Findings: {len(self.findings)}",
            f"Critical: {len(self.critical_findings)}  High: {len(self.high_findings)}",
        ]
        if self.findings:
            lines.append("\nTop Findings:")
            for f in sorted(self.findings, key=lambda x: x.severity.value)[:5]:
                lines.append(f"  [{f.severity.value}] {f.title} ({f.event_time.strftime('%Y-%m-%d %H:%M')})")
        return "\n".join(lines)


class CloudTrailAuditor:
    """
    Analyses CloudTrail events and generates compliance audit reports.

    Detects:
    - Root account usage (PCI DSS Req 8.2.2)
    - IAM policy changes (ISO 27001 A.9)
    - Failed authentication attempts (PCI DSS Req 10.2.4)
    - CloudTrail disable/delete attempts (PCI DSS Req 10.5)
    - Network configuration changes (ISO 27001 A.13)
    - Suspicious API patterns
    """

    # High-risk IAM events to flag
    HIGH_RISK_IAM_EVENTS = {
        "CreateUser", "DeleteUser", "AttachUserPolicy", "DetachUserPolicy",
        "AttachRolePolicy", "DetachRolePolicy", "CreatePolicy", "DeletePolicy",
        "PutUserPolicy", "DeleteUserPolicy", "CreateAccessKey", "DeleteAccessKey",
        "UpdateLoginProfile", "CreateLoginProfile"
    }

    # Network change events
    NETWORK_CHANGE_EVENTS = {
        "CreateInternetGateway", "AttachInternetGateway", "DeleteVpc",
        "ModifyVpcAttribute", "CreateSecurityGroup", "AuthorizeSecurityGroupIngress",
        "DeleteNetworkAcl", "CreateNetworkAclEntry"
    }

    # CloudTrail tampering events
    CLOUDTRAIL_TAMPER_EVENTS = {
        "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"
    }

    def analyse_events(self, events: List[CloudTrailEvent], organisation: str = "FS Client") -> AuditReport:
        """Analyse a list of CloudTrail events and return an AuditReport."""
        if not events:
            return AuditReport(
                organisation=organisation,
                audit_period_start=datetime.utcnow() - timedelta(days=30),
                audit_period_end=datetime.utcnow(),
                events_analysed=0
            )

        start_time = min(e.event_time for e in events)
        end_time = max(e.event_time for e in events)

        report = AuditReport(
            organisation=organisation,
            audit_period_start=start_time,
            audit_period_end=end_time,
            events_analysed=len(events)
        )

        for i, event in enumerate(events):
            findings = self._analyse_event(event, finding_counter=i)
            report.findings.extend(findings)

        return report

    def _analyse_event(self, event: CloudTrailEvent, finding_counter: int = 0) -> List[AuditFinding]:
        findings = []

        # Root account usage
        if event.is_root_user:
            findings.append(AuditFinding(
                finding_id=f"FIND-{finding_counter:04d}-ROOT",
                severity=EventSeverity.CRITICAL,
                category=EventCategory.ROOT_ACTIVITY,
                title="Root Account API Activity Detected",
                description=f"Root account used for {event.event_name} from {event.source_ip}",
                event_id=event.event_id,
                event_time=event.event_time,
                user_arn=event.user_identity_arn,
                source_ip=event.source_ip,
                remediation="Investigate root account usage immediately. Enable SCP to restrict root actions. Remove root access keys.",
                compliance_refs=["PCI-8.2.2", "ISO-A.9.2.3"]
            ))

        # CloudTrail tampering
        if event.event_source == "cloudtrail.amazonaws.com" and event.event_name in self.CLOUDTRAIL_TAMPER_EVENTS:
            findings.append(AuditFinding(
                finding_id=f"FIND-{finding_counter:04d}-CT",
                severity=EventSeverity.CRITICAL,
                category=EventCategory.CONFIG_CHANGE,
                title=f"CloudTrail Tampered: {event.event_name}",
                description=f"CloudTrail modified ({event.event_name}) by {event.user_identity_arn}",
                event_id=event.event_id,
                event_time=event.event_time,
                user_arn=event.user_identity_arn,
                source_ip=event.source_ip,
                remediation="Restore CloudTrail configuration. Investigate user. Apply SCP to deny CloudTrail modification.",
                compliance_refs=["PCI-10.5", "ISO-A.12.4.2"]
            ))

        # High-risk IAM changes
        if event.is_iam_event and event.event_name in self.HIGH_RISK_IAM_EVENTS:
            findings.append(AuditFinding(
                finding_id=f"FIND-{finding_counter:04d}-IAM",
                severity=EventSeverity.HIGH,
                category=EventCategory.IAM_CHANGE,
                title=f"High-Risk IAM Change: {event.event_name}",
                description=f"IAM modification {event.event_name} by {event.user_identity_arn}",
                event_id=event.event_id,
                event_time=event.event_time,
                user_arn=event.user_identity_arn,
                source_ip=event.source_ip,
                remediation="Review IAM change. Validate against change management process. Revert if unauthorised.",
                compliance_refs=["PCI-7.2", "ISO-A.9.2.5"]
            ))

        # Failed authentication
        if event.is_failed and event.event_name in ("ConsoleLogin", "GetSessionToken"):
            findings.append(AuditFinding(
                finding_id=f"FIND-{finding_counter:04d}-AUTH",
                severity=EventSeverity.MEDIUM,
                category=EventCategory.LOGIN,
                title="Failed Authentication Attempt",
                description=f"Failed login for {event.user_identity_arn} from {event.source_ip}: {event.error_code}",
                event_id=event.event_id,
                event_time=event.event_time,
                user_arn=event.user_identity_arn,
                source_ip=event.source_ip,
                remediation="Monitor for repeated failures. Consider IP-based blocking via WAF if pattern continues.",
                compliance_refs=["PCI-10.2.4", "ISO-A.9.4.2"]
            ))

        # Network changes
        if event.event_name in self.NETWORK_CHANGE_EVENTS:
            severity = EventSeverity.HIGH if "Internet" in event.event_name or "Delete" in event.event_name else EventSeverity.MEDIUM
            findings.append(AuditFinding(
                finding_id=f"FIND-{finding_counter:04d}-NET",
                severity=severity,
                category=EventCategory.NETWORK_CHANGE,
                title=f"Network Configuration Change: {event.event_name}",
                description=f"Network change {event.event_name} by {event.user_identity_arn} in {event.aws_region}",
                event_id=event.event_id,
                event_time=event.event_time,
                user_arn=event.user_identity_arn,
                source_ip=event.source_ip,
                remediation="Validate network change against approved change request. Review security group/NACL rules.",
                compliance_refs=["PCI-1.3", "ISO-A.13.1.1"]
            ))

        return findings

    def check_cloudtrail_coverage(self, config: Dict) -> Dict:
        """Validate CloudTrail is correctly configured for compliance."""
        checks = {
            "multi_region_trail": config.get("cloudtrail_multi_region", False),
            "log_file_validation": config.get("cloudtrail_log_validation", False),
            "s3_bucket_encrypted": config.get("cloudtrail_s3_encrypted", False),
            "s3_public_access_blocked": config.get("public_access_block_s3", False),
            "cloudwatch_logs_enabled": config.get("cloudtrail_cloudwatch", False),
        }
        all_pass = all(checks.values())
        return {
            "compliant": all_pass,
            "checks": checks,
            "failed_checks": [k for k, v in checks.items() if not v],
        }
