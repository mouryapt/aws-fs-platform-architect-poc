"""
vpc_architecture.py
===================
AWS VPC architecture design module for Financial Services environments.

Demonstrates:
- Multi-VPC design with CDE (PCI DSS) isolation
- Transit Gateway hub-and-spoke network topology
- Subnet segmentation (public, private, data, management)
- NACL and Security Group rule governance
- Network architecture validation
"""

import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional, Dict


VPC_TYPE_PRODUCTION = "production"
VPC_TYPE_DEVELOPMENT = "development"
VPC_TYPE_CDE = "cde"  # Cardholder Data Environment (PCI DSS)
VPC_TYPE_SHARED_SERVICES = "shared_services"

SUBNET_TYPE_PUBLIC = "public"
SUBNET_TYPE_PRIVATE = "private"
SUBNET_TYPE_DATA = "data"
SUBNET_TYPE_MANAGEMENT = "management"


@dataclass
class SubnetSpec:
    """Specification for a subnet within a VPC."""
    name: str
    cidr: str
    subnet_type: str
    availability_zone: str
    has_nat_gateway: bool = False
    has_internet_access: bool = False

    def __post_init__(self):
        # Validate CIDR
        ipaddress.ip_network(self.cidr, strict=False)

    @property
    def is_public(self) -> bool:
        return self.subnet_type == SUBNET_TYPE_PUBLIC

    @property
    def cidr_network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.cidr, strict=False)

    @property
    def host_count(self) -> int:
        return self.cidr_network.num_addresses - 2  # Exclude network and broadcast


@dataclass
class NaclRule:
    """Network ACL rule specification."""
    rule_number: int
    protocol: str  # "tcp", "udp", "icmp", "-1" (all)
    action: str    # "allow" or "deny"
    cidr: str
    from_port: Optional[int] = None
    to_port: Optional[int] = None
    egress: bool = False

    def is_allow(self) -> bool:
        return self.action == "allow"

    def is_deny(self) -> bool:
        return self.action == "deny"


@dataclass
class VpcSpec:
    """Full VPC specification for a Financial Services AWS account."""
    name: str
    cidr: str
    vpc_type: str
    enable_flow_logs: bool = True
    enable_dns_hostnames: bool = True
    enable_dns_support: bool = True
    subnets: List[SubnetSpec] = field(default_factory=list)
    nacl_rules: List[NaclRule] = field(default_factory=list)
    transit_gateway_attached: bool = False
    internet_gateway: bool = False

    def __post_init__(self):
        ipaddress.ip_network(self.cidr, strict=False)

    @property
    def cidr_network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.cidr, strict=False)

    @property
    def is_cde(self) -> bool:
        return self.vpc_type == VPC_TYPE_CDE

    @property
    def public_subnets(self) -> List[SubnetSpec]:
        return [s for s in self.subnets if s.subnet_type == SUBNET_TYPE_PUBLIC]

    @property
    def private_subnets(self) -> List[SubnetSpec]:
        return [s for s in self.subnets if s.subnet_type == SUBNET_TYPE_PRIVATE]

    @property
    def data_subnets(self) -> List[SubnetSpec]:
        return [s for s in self.subnets if s.subnet_type == SUBNET_TYPE_DATA]


class VpcArchitectureDesigner:
    """
    Designs multi-VPC AWS architectures for Financial Services environments.

    Key design principles:
    1. CDE isolation — no internet gateway, no NAT, VPN-only access
    2. Least-privilege routing via Transit Gateway route tables
    3. Flow logs enabled on all VPCs for compliance
    4. Separate subnets per tier (public/private/data/mgmt)
    """

    def __init__(self, organisation: str, region: str = "eu-west-2"):
        self.organisation = organisation
        self.region = region
        self._vpcs: Dict[str, VpcSpec] = {}

    def design_production_vpc(self, cidr: str = "10.0.0.0/16") -> VpcSpec:
        """Design a production VPC with standard 3-tier architecture."""
        vpc = VpcSpec(
            name=f"{self.organisation}-prod",
            cidr=cidr,
            vpc_type=VPC_TYPE_PRODUCTION,
            enable_flow_logs=True,
            internet_gateway=True,
            transit_gateway_attached=True,
            subnets=[
                SubnetSpec("prod-public-a", "10.0.0.0/24", SUBNET_TYPE_PUBLIC, "eu-west-2a", has_nat_gateway=True, has_internet_access=True),
                SubnetSpec("prod-public-b", "10.0.1.0/24", SUBNET_TYPE_PUBLIC, "eu-west-2b", has_internet_access=True),
                SubnetSpec("prod-private-a", "10.0.10.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a"),
                SubnetSpec("prod-private-b", "10.0.11.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2b"),
                SubnetSpec("prod-data-a", "10.0.20.0/24", SUBNET_TYPE_DATA, "eu-west-2a"),
                SubnetSpec("prod-data-b", "10.0.21.0/24", SUBNET_TYPE_DATA, "eu-west-2b"),
            ]
        )
        self._vpcs["production"] = vpc
        return vpc

    def design_cde_vpc(self, cidr: str = "10.2.0.0/16") -> VpcSpec:
        """
        Design a PCI DSS CDE VPC with complete internet isolation.

        PCI DSS Requirement 1.3: Prohibit direct public access between the
        Internet and any component in the cardholder data environment.
        """
        vpc = VpcSpec(
            name=f"{self.organisation}-cde",
            cidr=cidr,
            vpc_type=VPC_TYPE_CDE,
            enable_flow_logs=True,
            internet_gateway=False,     # No IGW — CDE requirement
            transit_gateway_attached=True,  # Private connectivity only
            subnets=[
                SubnetSpec("cde-app-a", "10.2.0.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a"),
                SubnetSpec("cde-app-b", "10.2.1.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2b"),
                SubnetSpec("cde-data-a", "10.2.10.0/24", SUBNET_TYPE_DATA, "eu-west-2a"),
                SubnetSpec("cde-data-b", "10.2.11.0/24", SUBNET_TYPE_DATA, "eu-west-2b"),
            ],
            nacl_rules=[
                # Allow only from shared services CIDR (10.3.0.0/16)
                NaclRule(100, "tcp", "allow", "10.3.0.0/16", 443, 443),
                NaclRule(110, "tcp", "allow", "10.3.0.0/16", 1024, 65535),
                # Deny all internet-routable CIDRs
                NaclRule(200, "-1", "deny", "0.0.0.0/0"),
                NaclRule(32766, "-1", "deny", "0.0.0.0/0"),
            ]
        )
        self._vpcs["cde"] = vpc
        return vpc

    def design_shared_services_vpc(self, cidr: str = "10.3.0.0/16") -> VpcSpec:
        """Design a shared services VPC for centralised logging, DNS, and monitoring."""
        vpc = VpcSpec(
            name=f"{self.organisation}-shared",
            cidr=cidr,
            vpc_type=VPC_TYPE_SHARED_SERVICES,
            enable_flow_logs=True,
            transit_gateway_attached=True,
            subnets=[
                SubnetSpec("shared-mgmt-a", "10.3.0.0/24", SUBNET_TYPE_MANAGEMENT, "eu-west-2a"),
                SubnetSpec("shared-mgmt-b", "10.3.1.0/24", SUBNET_TYPE_MANAGEMENT, "eu-west-2b"),
                SubnetSpec("shared-private-a", "10.3.10.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a"),
            ]
        )
        self._vpcs["shared_services"] = vpc
        return vpc

    def validate_cde_isolation(self, vpc: VpcSpec) -> Dict:
        """
        Validate that a CDE VPC meets PCI DSS isolation requirements.

        Returns a dict with validation results and any violations found.
        """
        violations = []
        checks = {}

        # Check 1: No Internet Gateway
        checks["no_internet_gateway"] = not vpc.internet_gateway
        if vpc.internet_gateway:
            violations.append("CDE VPC must not have an Internet Gateway (PCI DSS Req 1.3)")

        # Check 2: Flow logs enabled
        checks["flow_logs_enabled"] = vpc.enable_flow_logs
        if not vpc.enable_flow_logs:
            violations.append("VPC Flow Logs must be enabled (ISO 27001 A.12.4.1)")

        # Check 3: No public subnets
        checks["no_public_subnets"] = len(vpc.public_subnets) == 0
        if vpc.public_subnets:
            violations.append(f"CDE VPC has {len(vpc.public_subnets)} public subnet(s) — not permitted")

        # Check 4: NACL deny rules present
        deny_rules = [r for r in vpc.nacl_rules if r.is_deny()]
        checks["nacl_deny_rules_present"] = len(deny_rules) > 0
        if not deny_rules:
            violations.append("No NACL deny rules found — CDE must restrict all unauthorised traffic")

        # Check 5: Transit Gateway attached for private connectivity
        checks["transit_gateway_attached"] = vpc.transit_gateway_attached

        return {
            "vpc_name": vpc.name,
            "vpc_type": vpc.vpc_type,
            "is_compliant": len(violations) == 0,
            "violations": violations,
            "checks": checks,
        }

    def validate_cidr_overlap(self) -> List[str]:
        """Check that no VPC CIDRs overlap — a fundamental networking requirement."""
        networks = []
        overlaps = []
        for name, vpc in self._vpcs.items():
            net = vpc.cidr_network
            for existing_name, existing_net in networks:
                if net.overlaps(existing_net):
                    overlaps.append(f"{name} ({vpc.cidr}) overlaps with {existing_name} ({existing_net})")
            networks.append((name, net))
        return overlaps

    def get_all_vpcs(self) -> Dict[str, VpcSpec]:
        return dict(self._vpcs)

    def generate_network_summary(self) -> Dict:
        """Generate a summary of the designed network architecture."""
        summary = {
            "organisation": self.organisation,
            "region": self.region,
            "vpc_count": len(self._vpcs),
            "vpcs": {}
        }
        for name, vpc in self._vpcs.items():
            summary["vpcs"][name] = {
                "cidr": vpc.cidr,
                "type": vpc.vpc_type,
                "subnet_count": len(vpc.subnets),
                "flow_logs": vpc.enable_flow_logs,
                "internet_gateway": vpc.internet_gateway,
                "transit_gateway": vpc.transit_gateway_attached,
                "is_cde": vpc.is_cde,
            }
        return summary
