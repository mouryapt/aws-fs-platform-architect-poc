"""
Tests for vpc_architecture.py
VPC design, CDE isolation, and network architecture validation.
"""

import pytest
import ipaddress
from src.vpc_architecture import (
    VpcArchitectureDesigner, VpcSpec, SubnetSpec, NaclRule,
    VPC_TYPE_PRODUCTION, VPC_TYPE_CDE, VPC_TYPE_SHARED_SERVICES,
    SUBNET_TYPE_PUBLIC, SUBNET_TYPE_PRIVATE, SUBNET_TYPE_DATA, SUBNET_TYPE_MANAGEMENT
)


class TestSubnetSpec:
    def test_subnet_created_with_valid_cidr(self):
        s = SubnetSpec("test-subnet", "10.0.0.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a")
        assert s.name == "test-subnet"
        assert s.cidr == "10.0.0.0/24"

    def test_subnet_is_public_flag(self):
        public = SubnetSpec("pub", "10.0.0.0/24", SUBNET_TYPE_PUBLIC, "eu-west-2a")
        private = SubnetSpec("priv", "10.0.1.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a")
        assert public.is_public is True
        assert private.is_public is False

    def test_subnet_host_count(self):
        s = SubnetSpec("test", "10.0.0.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a")
        # /24 = 256 addresses - 2 = 254 usable
        assert s.host_count == 254

    def test_subnet_invalid_cidr_raises(self):
        with pytest.raises(ValueError):
            SubnetSpec("bad", "not-a-cidr", SUBNET_TYPE_PRIVATE, "eu-west-2a")

    def test_subnet_cidr_network_property(self):
        s = SubnetSpec("test", "10.1.0.0/16", SUBNET_TYPE_DATA, "eu-west-2b")
        assert isinstance(s.cidr_network, ipaddress.IPv4Network)
        assert str(s.cidr_network) == "10.1.0.0/16"


class TestNaclRule:
    def test_allow_rule(self):
        rule = NaclRule(100, "tcp", "allow", "10.0.0.0/8", 443, 443)
        assert rule.is_allow() is True
        assert rule.is_deny() is False

    def test_deny_rule(self):
        rule = NaclRule(32766, "-1", "deny", "0.0.0.0/0")
        assert rule.is_deny() is True
        assert rule.is_allow() is False

    def test_rule_number_stored(self):
        rule = NaclRule(200, "tcp", "deny", "0.0.0.0/0", 80, 80)
        assert rule.rule_number == 200


class TestVpcSpec:
    def test_vpc_created_with_valid_cidr(self):
        vpc = VpcSpec("test-vpc", "10.0.0.0/16", VPC_TYPE_PRODUCTION)
        assert vpc.name == "test-vpc"
        assert vpc.cidr == "10.0.0.0/16"

    def test_vpc_invalid_cidr_raises(self):
        with pytest.raises(ValueError):
            VpcSpec("bad", "999.999.0.0/16", VPC_TYPE_PRODUCTION)

    def test_vpc_is_cde(self):
        cde_vpc = VpcSpec("cde", "10.2.0.0/16", VPC_TYPE_CDE)
        prod_vpc = VpcSpec("prod", "10.0.0.0/16", VPC_TYPE_PRODUCTION)
        assert cde_vpc.is_cde is True
        assert prod_vpc.is_cde is False

    def test_vpc_public_subnets_filter(self):
        subnets = [
            SubnetSpec("pub1", "10.0.0.0/24", SUBNET_TYPE_PUBLIC, "eu-west-2a"),
            SubnetSpec("priv1", "10.0.1.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a"),
        ]
        vpc = VpcSpec("test", "10.0.0.0/16", VPC_TYPE_PRODUCTION, subnets=subnets)
        assert len(vpc.public_subnets) == 1
        assert vpc.public_subnets[0].name == "pub1"

    def test_vpc_data_subnets_filter(self):
        subnets = [
            SubnetSpec("data1", "10.0.20.0/24", SUBNET_TYPE_DATA, "eu-west-2a"),
            SubnetSpec("data2", "10.0.21.0/24", SUBNET_TYPE_DATA, "eu-west-2b"),
            SubnetSpec("priv1", "10.0.1.0/24", SUBNET_TYPE_PRIVATE, "eu-west-2a"),
        ]
        vpc = VpcSpec("test", "10.0.0.0/16", VPC_TYPE_PRODUCTION, subnets=subnets)
        assert len(vpc.data_subnets) == 2


class TestVpcArchitectureDesigner:
    def setup_method(self):
        self.designer = VpcArchitectureDesigner("FSCO", region="eu-west-2")

    def test_designer_creates_production_vpc(self):
        vpc = self.designer.design_production_vpc()
        assert vpc.vpc_type == VPC_TYPE_PRODUCTION
        assert vpc.internet_gateway is True
        assert vpc.enable_flow_logs is True

    def test_production_vpc_has_subnets(self):
        vpc = self.designer.design_production_vpc()
        assert len(vpc.subnets) > 0
        assert len(vpc.public_subnets) >= 2
        assert len(vpc.private_subnets) >= 2

    def test_designer_creates_cde_vpc(self):
        vpc = self.designer.design_cde_vpc()
        assert vpc.vpc_type == VPC_TYPE_CDE
        assert vpc.internet_gateway is False

    def test_cde_vpc_has_no_public_subnets(self):
        vpc = self.designer.design_cde_vpc()
        assert len(vpc.public_subnets) == 0

    def test_cde_vpc_has_nacl_deny_rules(self):
        vpc = self.designer.design_cde_vpc()
        deny_rules = [r for r in vpc.nacl_rules if r.is_deny()]
        assert len(deny_rules) > 0

    def test_cde_isolation_validation_passes_compliant_vpc(self):
        vpc = self.designer.design_cde_vpc()
        result = self.designer.validate_cde_isolation(vpc)
        assert result["is_compliant"] is True
        assert len(result["violations"]) == 0

    def test_cde_isolation_fails_if_internet_gateway(self):
        vpc = self.designer.design_cde_vpc()
        vpc.internet_gateway = True  # Break compliance
        result = self.designer.validate_cde_isolation(vpc)
        assert result["is_compliant"] is False
        assert any("Internet Gateway" in v for v in result["violations"])

    def test_cde_isolation_fails_if_no_flow_logs(self):
        vpc = self.designer.design_cde_vpc()
        vpc.enable_flow_logs = False
        result = self.designer.validate_cde_isolation(vpc)
        assert result["is_compliant"] is False

    def test_cidr_overlap_detection(self):
        self.designer.design_production_vpc("10.0.0.0/16")
        self.designer.design_cde_vpc("10.2.0.0/16")
        overlaps = self.designer.validate_cidr_overlap()
        assert len(overlaps) == 0

    def test_cidr_overlap_detected_when_overlapping(self):
        self.designer.design_production_vpc("10.0.0.0/8")
        self.designer.design_cde_vpc("10.2.0.0/16")
        overlaps = self.designer.validate_cidr_overlap()
        assert len(overlaps) > 0

    def test_network_summary_returned(self):
        self.designer.design_production_vpc()
        self.designer.design_cde_vpc()
        summary = self.designer.generate_network_summary()
        assert summary["vpc_count"] == 2
        assert "production" in summary["vpcs"]
        assert "cde" in summary["vpcs"]

    def test_shared_services_vpc_created(self):
        vpc = self.designer.design_shared_services_vpc()
        assert vpc.vpc_type == VPC_TYPE_SHARED_SERVICES
        assert vpc.transit_gateway_attached is True
