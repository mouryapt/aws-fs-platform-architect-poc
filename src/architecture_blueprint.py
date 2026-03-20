"""
architecture_blueprint.py
=========================
Reference architecture blueprint generator for AWS Financial Services platforms.

Demonstrates:
- Structured reference architecture asset production
- Standards documentation and deployment guidelines
- Architectural roadmap generation
- Blueprint validation against design principles
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class ComplianceFramework(Enum):
    ISO_27001 = "ISO 27001"
    PCI_DSS = "PCI DSS v4.0"
    SOC2 = "SOC 2 Type II"


class ArchitectureLayer(Enum):
    NETWORK = "Network"
    COMPUTE = "Compute"
    DATA = "Data"
    SECURITY = "Security"
    OBSERVABILITY = "Observability"
    IDENTITY = "Identity & Access"


@dataclass
class ArchitecturalPrinciple:
    """A named architectural principle with rationale."""
    name: str
    description: str
    aws_services: List[str]
    compliance_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "principle": self.name,
            "description": self.description,
            "aws_services": self.aws_services,
            "compliance_refs": self.compliance_refs,
        }


@dataclass
class BlueprintComponent:
    """A component in the reference architecture blueprint."""
    layer: ArchitectureLayer
    component_name: str
    aws_services: List[str]
    description: str
    mandatory: bool = True
    compliance_controls: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "layer": self.layer.value,
            "component": self.component_name,
            "aws_services": self.aws_services,
            "description": self.description,
            "mandatory": self.mandatory,
            "compliance_controls": self.compliance_controls,
        }


@dataclass
class ArchitectureBlueprint:
    """
    Generates a reference architecture blueprint for an AWS FS platform.

    Produces:
    - Architecture principles
    - Component inventory by layer
    - Compliance control mapping
    - Deployment guidelines
    - Architecture roadmap
    """
    organisation: str
    environment: str
    compliance_frameworks: List[str] = field(default_factory=lambda: ["ISO_27001", "PCI_DSS"])

    def _get_principles(self) -> List[ArchitecturalPrinciple]:
        return [
            ArchitecturalPrinciple(
                name="Security by Design",
                description="Security controls are embedded in architecture from inception, not added post-deployment",
                aws_services=["IAM", "SecurityHub", "GuardDuty", "WAF", "KMS"],
                compliance_refs=["ISO-A.14.2.1", "PCI-6.3"]
            ),
            ArchitecturalPrinciple(
                name="Defence in Depth",
                description="Multiple security layers (VPC, NACL, Security Group, WAF, IAM) ensure no single point of failure",
                aws_services=["VPC", "NACL", "SecurityGroup", "WAF", "IAM"],
                compliance_refs=["PCI-1.3", "ISO-A.13.1.3"]
            ),
            ArchitecturalPrinciple(
                name="Least Privilege Access",
                description="All IAM roles and SCPs follow minimum necessary permissions principle",
                aws_services=["IAM", "SCP", "Organizations"],
                compliance_refs=["ISO-A.9.1.2", "PCI-7.2"]
            ),
            ArchitecturalPrinciple(
                name="Infrastructure as Code",
                description="All infrastructure provisioned via Terraform modules with automated policy validation",
                aws_services=["CloudFormation", "SSM", "CodePipeline"],
                compliance_refs=["ISO-A.14.2.2", "PCI-6.4"]
            ),
            ArchitecturalPrinciple(
                name="Centralised Observability",
                description="All logs, metrics, and events centralised in shared services account for audit and alerting",
                aws_services=["CloudTrail", "CloudWatch", "Config", "SecurityHub"],
                compliance_refs=["ISO-A.12.4.1", "PCI-10.2"]
            ),
            ArchitecturalPrinciple(
                name="Cost Efficiency",
                description="Right-sized compute, serverless-first for batch workloads, Reserved Instances for baseline",
                aws_services=["Lambda", "Fargate", "CostExplorer", "ComputeOptimizer"],
                compliance_refs=[]
            ),
            ArchitecturalPrinciple(
                name="Resilience & High Availability",
                description="Multi-AZ deployments, automated failover, and recovery point objectives defined per workload",
                aws_services=["ELB", "RDS", "Route53", "AutoScaling"],
                compliance_refs=["ISO-A.17.1.1", "PCI-12.10"]
            ),
        ]

    def _get_components(self) -> List[BlueprintComponent]:
        return [
            # Network Layer
            BlueprintComponent(
                layer=ArchitectureLayer.NETWORK,
                component_name="Multi-Account VPC Design",
                aws_services=["VPC", "Transit Gateway", "VPN Gateway", "Direct Connect"],
                description="Hub-and-spoke topology with Transit Gateway; CDE VPC isolated with no internet gateway",
                mandatory=True,
                compliance_controls=["PCI-1.3", "ISO-A.13.1.1"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.NETWORK,
                component_name="NACL Governance",
                aws_services=["NACL"],
                description="Stateless NACL rules with explicit deny-all defaults; allowlist for required traffic only",
                mandatory=True,
                compliance_controls=["PCI-1.3.4", "ISO-A.13.1.3"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.NETWORK,
                component_name="WAF & DDoS Protection",
                aws_services=["WAF", "Shield"],
                description="AWS WAF with managed rule groups; Shield Standard on all public endpoints",
                mandatory=True,
                compliance_controls=["PCI-6.4", "ISO-A.13.1.2"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.NETWORK,
                component_name="VPC Flow Logs",
                aws_services=["VPC Flow Logs", "S3", "CloudWatch Logs"],
                description="Flow logs enabled on all VPCs; retained 90 days in S3 with lifecycle policies",
                mandatory=True,
                compliance_controls=["ISO-A.12.4.1", "PCI-10.2"]
            ),
            # Compute Layer
            BlueprintComponent(
                layer=ArchitectureLayer.COMPUTE,
                component_name="EKS Containerisation",
                aws_services=["EKS", "ECR", "Fargate"],
                description="Managed Kubernetes clusters for containerised workloads; private node groups only",
                mandatory=False,
                compliance_controls=["PCI-6.3", "ISO-A.12.5.1"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.COMPUTE,
                component_name="Lambda Serverless",
                aws_services=["Lambda", "EventBridge", "SQS"],
                description="Lambda for event-driven and scheduled batch workloads; VPC-attached for CDE access",
                mandatory=False,
                compliance_controls=["ISO-A.14.2.1"]
            ),
            # Data Layer
            BlueprintComponent(
                layer=ArchitectureLayer.DATA,
                component_name="Encrypted Data Stores",
                aws_services=["RDS", "S3", "EBS", "KMS"],
                description="All data stores encrypted with KMS customer-managed keys; automatic key rotation enabled",
                mandatory=True,
                compliance_controls=["PCI-3.5", "ISO-A.10.1.1"]
            ),
            # Security Layer
            BlueprintComponent(
                layer=ArchitectureLayer.SECURITY,
                component_name="GuardDuty & Security Hub",
                aws_services=["GuardDuty", "SecurityHub", "Inspector"],
                description="GuardDuty with S3/EKS/Malware protection; SecurityHub aggregating findings across accounts",
                mandatory=True,
                compliance_controls=["PCI-11.5", "ISO-A.12.6.1"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.SECURITY,
                component_name="AWS Config Conformance Packs",
                aws_services=["Config", "Systems Manager"],
                description="Managed Config rules with PCI DSS and ISO 27001 conformance packs; automated remediation",
                mandatory=True,
                compliance_controls=["ISO-A.18.1.3", "PCI-12.3"]
            ),
            # Observability Layer
            BlueprintComponent(
                layer=ArchitectureLayer.OBSERVABILITY,
                component_name="Centralised CloudTrail",
                aws_services=["CloudTrail", "S3", "CloudWatch"],
                description="Multi-region trail in management account; log file validation; encrypted S3 storage",
                mandatory=True,
                compliance_controls=["PCI-10.2", "ISO-A.12.4.1"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.OBSERVABILITY,
                component_name="CloudWatch Dashboards & Alerting",
                aws_services=["CloudWatch", "SNS"],
                description="Centralised dashboards for security, cost, and platform health; SNS alerting for critical findings",
                mandatory=True,
                compliance_controls=["ISO-A.12.4.2"]
            ),
            # Identity Layer
            BlueprintComponent(
                layer=ArchitectureLayer.IDENTITY,
                component_name="AWS Organizations & SCPs",
                aws_services=["Organizations", "SCP", "IAM Identity Center"],
                description="SCPs enforcing MFA, region restrictions, and service allow-lists; SSO via IAM Identity Center",
                mandatory=True,
                compliance_controls=["PCI-7.2", "ISO-A.9.1.1"]
            ),
            BlueprintComponent(
                layer=ArchitectureLayer.IDENTITY,
                component_name="KMS Key Management",
                aws_services=["KMS", "Secrets Manager"],
                description="CMKs per environment with automatic rotation; secrets managed via Secrets Manager (no plaintext)",
                mandatory=True,
                compliance_controls=["PCI-12.3", "ISO-A.10.1.2"]
            ),
        ]

    def generate(self) -> Dict:
        """Generate the full reference architecture blueprint."""
        principles = self._get_principles()
        components = self._get_components()

        # Group components by layer
        by_layer: Dict[str, List[Dict]] = {}
        for c in components:
            layer_key = c.layer.value
            by_layer.setdefault(layer_key, []).append(c.to_dict())

        return {
            "organisation": self.organisation,
            "environment": self.environment,
            "compliance_frameworks": self.compliance_frameworks,
            "architecture_principles": [p.to_dict() for p in principles],
            "components_by_layer": by_layer,
            "component_count": len(components),
            "mandatory_components": len([c for c in components if c.mandatory]),
            "optional_components": len([c for c in components if not c.mandatory]),
        }

    def validate_completeness(self) -> Dict:
        """Validate that the blueprint covers all mandatory components."""
        components = self._get_components()
        mandatory = [c for c in components if c.mandatory]
        optional = [c for c in components if not c.mandatory]

        layers_covered = set(c.layer for c in mandatory)
        all_layers = set(ArchitectureLayer)
        missing_layers = all_layers - layers_covered

        return {
            "total_components": len(components),
            "mandatory_covered": len(mandatory),
            "optional_available": len(optional),
            "layers_covered": [l.value for l in layers_covered],
            "layers_missing": [l.value for l in missing_layers],
            "is_complete": len(missing_layers) == 0,
        }

    def get_compliance_coverage(self) -> Dict:
        """Map components to compliance controls for audit reporting."""
        components = self._get_components()
        control_coverage: Dict[str, List[str]] = {}
        for c in components:
            for control in c.compliance_controls:
                control_coverage.setdefault(control, []).append(c.component_name)

        return {
            "total_controls_referenced": len(control_coverage),
            "control_coverage": control_coverage,
        }

    def generate_deployment_guidelines(self) -> List[str]:
        """Generate ordered deployment guidelines for the reference architecture."""
        return [
            "1. Set up AWS Organizations with management account and OU structure",
            "2. Apply Service Control Policies (SCPs) enforcing MFA, region, and service restrictions",
            "3. Enable AWS Config and CloudTrail in all accounts (management account aggregator)",
            "4. Enable GuardDuty and Security Hub with cross-account aggregation",
            "5. Provision Transit Gateway in network account; attach VPCs with appropriate route tables",
            "6. Create VPCs per environment (shared-services, production, development, CDE)",
            "7. Configure NACLs with explicit deny rules and allowlists for required traffic",
            "8. Deploy KMS customer-managed keys with automatic rotation; store in Secrets Manager",
            "9. Provision EKS clusters in private subnets; configure node groups with IMDSv2",
            "10. Deploy Lambda functions in VPC-attached configuration for CDE workload access",
            "11. Enable S3 Block Public Access organisation-wide; apply KMS encryption to all buckets",
            "12. Configure CloudWatch dashboards and SNS alerting for security and platform events",
            "13. Implement Terraform module library with Sentinel policy-as-code validation",
            "14. Run AWS Config conformance packs (PCI DSS, ISO 27001) and review findings",
            "15. Conduct architecture review board sign-off before production deployment",
        ]
