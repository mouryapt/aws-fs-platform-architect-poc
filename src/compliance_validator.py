"""
compliance_validator.py
=======================
ISO 27001 and PCI DSS compliance validation for AWS infrastructure configurations.

Demonstrates:
- Automated compliance checking against FS regulatory frameworks
- Control mapping to ISO 27001 Annex A and PCI DSS requirements
- Compliance scoring and reporting
- Remediation guidance for failed controls
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class ComplianceFramework(Enum):
    ISO_27001 = "ISO 27001"
    PCI_DSS = "PCI DSS v4.0"


class ControlStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "N/A"
    WARNING = "WARNING"


@dataclass
class ControlResult:
    """Result of a single compliance control check."""
    control_id: str
    control_name: str
    framework: ComplianceFramework
    status: ControlStatus
    evidence: str
    remediation: Optional[str] = None

    @property
    def passed(self) -> bool:
        return self.status == ControlStatus.PASS

    @property
    def failed(self) -> bool:
        return self.status == ControlStatus.FAIL


@dataclass
class ComplianceReport:
    """Aggregated compliance report across all frameworks."""
    organisation: str
    environment: str
    results: List[ControlResult] = field(default_factory=list)

    @property
    def total_controls(self) -> int:
        return len(self.results)

    @property
    def passed_controls(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed_controls(self) -> int:
        return sum(1 for r in self.results if r.failed)

    @property
    def compliance_percentage(self) -> float:
        applicable = [r for r in self.results if r.status != ControlStatus.NOT_APPLICABLE]
        if not applicable:
            return 0.0
        return (sum(1 for r in applicable if r.passed) / len(applicable)) * 100

    @property
    def critical_failures(self) -> List[ControlResult]:
        return [r for r in self.results if r.failed]

    def summary(self) -> str:
        lines = [
            f"Compliance Report: {self.organisation} ({self.environment})",
            f"{'='*60}",
            f"Total Controls:  {self.total_controls}",
            f"Passed:          {self.passed_controls}",
            f"Failed:          {self.failed_controls}",
            f"Compliance:      {self.compliance_percentage:.1f}%",
        ]
        if self.critical_failures:
            lines.append(f"\nFailed Controls:")
            for r in self.critical_failures:
                lines.append(f"  [{r.framework.value}] {r.control_id}: {r.control_name}")
                if r.remediation:
                    lines.append(f"    Remediation: {r.remediation}")
        return "\n".join(lines)

    def by_framework(self, framework: ComplianceFramework) -> List[ControlResult]:
        return [r for r in self.results if r.framework == framework]


class ComplianceValidator:
    """
    Validates AWS infrastructure configurations against ISO 27001 and PCI DSS.

    Configuration dictionary expected keys:
    - vpc_flow_logs_enabled: bool
    - cloudtrail_enabled: bool
    - cloudtrail_multi_region: bool
    - cloudtrail_log_validation: bool
    - mfa_enabled: bool
    - root_mfa_enabled: bool
    - encryption_at_rest: bool
    - encryption_in_transit: bool
    - cde_isolated: bool
    - cde_no_internet_gateway: bool
    - iam_least_privilege: bool
    - password_policy_enabled: bool
    - security_hub_enabled: bool
    - config_enabled: bool
    - nacl_default_deny: bool
    - public_access_block_s3: bool
    - kms_key_rotation: bool
    - guardduty_enabled: bool
    """

    def validate_all(self, config: Dict) -> ComplianceReport:
        """Run all compliance checks and return a ComplianceReport."""
        report = ComplianceReport(
            organisation=config.get("organisation", "FS Client"),
            environment=config.get("environment", "production")
        )
        report.results.extend(self._check_iso_27001(config))
        report.results.extend(self._check_pci_dss(config))
        return report

    def _check_iso_27001(self, config: Dict) -> List[ControlResult]:
        results = []

        # A.9.1.1 — Access control policy
        results.append(ControlResult(
            control_id="ISO-A.9.1.1",
            control_name="Access control policy",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("iam_least_privilege") else ControlStatus.FAIL,
            evidence="IAM least-privilege policies applied" if config.get("iam_least_privilege") else "IAM policies not validated",
            remediation="Implement IAM least-privilege policies and SCPs" if not config.get("iam_least_privilege") else None
        ))

        # A.9.4.3 — Password management system
        results.append(ControlResult(
            control_id="ISO-A.9.4.3",
            control_name="Password management system",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("password_policy_enabled") else ControlStatus.FAIL,
            evidence="IAM password policy enforced" if config.get("password_policy_enabled") else "No password policy",
            remediation="Configure IAM account password policy with complexity requirements" if not config.get("password_policy_enabled") else None
        ))

        # A.9.4.2 — Secure log-on procedures (MFA)
        results.append(ControlResult(
            control_id="ISO-A.9.4.2",
            control_name="Secure log-on procedures (MFA)",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("mfa_enabled") else ControlStatus.FAIL,
            evidence="MFA enforced via IAM/SCP" if config.get("mfa_enabled") else "MFA not enforced",
            remediation="Enforce MFA via SCP: Deny actions if MultiFactorAuthPresent is false" if not config.get("mfa_enabled") else None
        ))

        # A.12.4.1 — Event logging
        results.append(ControlResult(
            control_id="ISO-A.12.4.1",
            control_name="Event logging",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("cloudtrail_enabled") else ControlStatus.FAIL,
            evidence="CloudTrail enabled in all regions" if config.get("cloudtrail_enabled") else "CloudTrail not enabled",
            remediation="Enable CloudTrail with multi-region trail and log validation" if not config.get("cloudtrail_enabled") else None
        ))

        # A.12.4.1 — Log integrity
        results.append(ControlResult(
            control_id="ISO-A.12.4.1b",
            control_name="Log file integrity validation",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("cloudtrail_log_validation") else ControlStatus.FAIL,
            evidence="CloudTrail log file validation enabled" if config.get("cloudtrail_log_validation") else "Log validation disabled",
            remediation="Enable CloudTrail log file validation (EnableLogFileValidation=true)" if not config.get("cloudtrail_log_validation") else None
        ))

        # A.13.1.1 — Network controls
        results.append(ControlResult(
            control_id="ISO-A.13.1.1",
            control_name="Network controls (VPC Flow Logs)",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("vpc_flow_logs_enabled") else ControlStatus.FAIL,
            evidence="VPC Flow Logs enabled on all VPCs" if config.get("vpc_flow_logs_enabled") else "VPC Flow Logs not enabled",
            remediation="Enable VPC Flow Logs to CloudWatch Logs or S3" if not config.get("vpc_flow_logs_enabled") else None
        ))

        # A.13.2.1 — Information transfer policies (encryption in transit)
        results.append(ControlResult(
            control_id="ISO-A.13.2.1",
            control_name="Encryption in transit",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("encryption_in_transit") else ControlStatus.FAIL,
            evidence="TLS enforced on all endpoints" if config.get("encryption_in_transit") else "Encryption in transit not verified",
            remediation="Enforce HTTPS/TLS via security groups (deny port 80) and ACM certificates" if not config.get("encryption_in_transit") else None
        ))

        # A.10.1.1 — Encryption at rest
        results.append(ControlResult(
            control_id="ISO-A.10.1.1",
            control_name="Encryption at rest (KMS)",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("encryption_at_rest") else ControlStatus.FAIL,
            evidence="KMS encryption applied to EBS, RDS, S3" if config.get("encryption_at_rest") else "Encryption at rest not configured",
            remediation="Enable KMS encryption on EBS volumes, RDS instances, and S3 buckets" if not config.get("encryption_at_rest") else None
        ))

        # A.12.6.1 — Management of technical vulnerabilities
        results.append(ControlResult(
            control_id="ISO-A.12.6.1",
            control_name="Vulnerability management (GuardDuty)",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("guardduty_enabled") else ControlStatus.FAIL,
            evidence="AWS GuardDuty enabled" if config.get("guardduty_enabled") else "GuardDuty not enabled",
            remediation="Enable AWS GuardDuty and SecurityHub in all regions" if not config.get("guardduty_enabled") else None
        ))

        # A.18.1.3 — Compliance monitoring (AWS Config)
        results.append(ControlResult(
            control_id="ISO-A.18.1.3",
            control_name="Compliance monitoring (AWS Config)",
            framework=ComplianceFramework.ISO_27001,
            status=ControlStatus.PASS if config.get("config_enabled") else ControlStatus.FAIL,
            evidence="AWS Config enabled with managed rules" if config.get("config_enabled") else "AWS Config not enabled",
            remediation="Enable AWS Config with conformance packs for ISO 27001" if not config.get("config_enabled") else None
        ))

        return results

    def _check_pci_dss(self, config: Dict) -> List[ControlResult]:
        results = []

        # Req 1.3 — Prohibit direct public access to CDE
        results.append(ControlResult(
            control_id="PCI-1.3",
            control_name="Prohibit direct public access to CDE",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("cde_no_internet_gateway") else ControlStatus.FAIL,
            evidence="CDE VPC has no Internet Gateway" if config.get("cde_no_internet_gateway") else "CDE may have internet access",
            remediation="Remove Internet Gateway from CDE VPC; use VPN/Direct Connect only" if not config.get("cde_no_internet_gateway") else None
        ))

        # Req 1.3.2 — CDE network isolation
        results.append(ControlResult(
            control_id="PCI-1.3.2",
            control_name="CDE network isolation",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("cde_isolated") else ControlStatus.FAIL,
            evidence="CDE isolated in dedicated VPC with NACL restrictions" if config.get("cde_isolated") else "CDE not isolated",
            remediation="Place cardholder data systems in isolated VPC with restrictive NACLs" if not config.get("cde_isolated") else None
        ))

        # Req 1.3.4 — Default deny NACLs
        results.append(ControlResult(
            control_id="PCI-1.3.4",
            control_name="Default deny network rules",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("nacl_default_deny") else ControlStatus.FAIL,
            evidence="NACL default deny rules configured" if config.get("nacl_default_deny") else "No default deny NACL rules",
            remediation="Add explicit DENY rules to NACLs for all unauthorised traffic" if not config.get("nacl_default_deny") else None
        ))

        # Req 3.5 — Encryption of stored cardholder data
        results.append(ControlResult(
            control_id="PCI-3.5",
            control_name="Encryption of stored cardholder data",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("encryption_at_rest") else ControlStatus.FAIL,
            evidence="KMS encryption enabled on data stores" if config.get("encryption_at_rest") else "Encryption at rest not configured",
            remediation="Enable KMS encryption on all data stores in CDE (RDS, EBS, S3)" if not config.get("encryption_at_rest") else None
        ))

        # Req 4.2.1 — Encryption of cardholder data in transit
        results.append(ControlResult(
            control_id="PCI-4.2.1",
            control_name="Strong cryptography for data in transit",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("encryption_in_transit") else ControlStatus.FAIL,
            evidence="TLS 1.2+ enforced on all connections" if config.get("encryption_in_transit") else "Transit encryption not verified",
            remediation="Enforce TLS 1.2+ and disable legacy protocols via security group rules" if not config.get("encryption_in_transit") else None
        ))

        # Req 7.2 — Least privilege access
        results.append(ControlResult(
            control_id="PCI-7.2",
            control_name="Least privilege access control",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("iam_least_privilege") else ControlStatus.FAIL,
            evidence="IAM roles follow least-privilege principle" if config.get("iam_least_privilege") else "IAM policies not validated",
            remediation="Review and restrict IAM policies to minimum required permissions" if not config.get("iam_least_privilege") else None
        ))

        # Req 8.4 — MFA for all non-console access
        results.append(ControlResult(
            control_id="PCI-8.4",
            control_name="Multi-factor authentication",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("mfa_enabled") else ControlStatus.FAIL,
            evidence="MFA enforced for all IAM users" if config.get("mfa_enabled") else "MFA not enforced",
            remediation="Enforce MFA via SCP for all human users accessing AWS console" if not config.get("mfa_enabled") else None
        ))

        # Req 8.2.2 — No shared credentials
        results.append(ControlResult(
            control_id="PCI-8.2.2",
            control_name="No shared credentials (root account MFA)",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("root_mfa_enabled") else ControlStatus.FAIL,
            evidence="Root account MFA enabled" if config.get("root_mfa_enabled") else "Root MFA not confirmed",
            remediation="Enable MFA on root account and remove root access keys" if not config.get("root_mfa_enabled") else None
        ))

        # Req 10.2 — Implement audit trails
        results.append(ControlResult(
            control_id="PCI-10.2",
            control_name="Audit trails (CloudTrail)",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("cloudtrail_enabled") else ControlStatus.FAIL,
            evidence="CloudTrail multi-region trail enabled" if config.get("cloudtrail_enabled") else "CloudTrail not enabled",
            remediation="Enable CloudTrail in all regions with log validation and S3 encryption" if not config.get("cloudtrail_enabled") else None
        ))

        # Req 10.5 — Secure audit trails
        results.append(ControlResult(
            control_id="PCI-10.5",
            control_name="Secure audit trails (S3 public access block)",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("public_access_block_s3") else ControlStatus.FAIL,
            evidence="S3 public access block enabled on log bucket" if config.get("public_access_block_s3") else "S3 public access not blocked",
            remediation="Enable S3 Block Public Access on CloudTrail log bucket" if not config.get("public_access_block_s3") else None
        ))

        # Req 11.5 — Deploy intrusion detection
        results.append(ControlResult(
            control_id="PCI-11.5",
            control_name="Intrusion detection (GuardDuty)",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("guardduty_enabled") else ControlStatus.FAIL,
            evidence="AWS GuardDuty enabled" if config.get("guardduty_enabled") else "GuardDuty not enabled",
            remediation="Enable GuardDuty with S3 protection and findings export to Security Hub" if not config.get("guardduty_enabled") else None
        ))

        # Req 12.3 — KMS key rotation
        results.append(ControlResult(
            control_id="PCI-12.3",
            control_name="Cryptographic key management (KMS rotation)",
            framework=ComplianceFramework.PCI_DSS,
            status=ControlStatus.PASS if config.get("kms_key_rotation") else ControlStatus.FAIL,
            evidence="KMS automatic key rotation enabled" if config.get("kms_key_rotation") else "KMS key rotation not enabled",
            remediation="Enable automatic key rotation on all KMS customer-managed keys" if not config.get("kms_key_rotation") else None
        ))

        return results
