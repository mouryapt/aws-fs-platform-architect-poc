"""
Tests for architecture_blueprint.py
Reference architecture blueprint generation and validation.
"""

import pytest
from src.architecture_blueprint import (
    ArchitectureBlueprint, ArchitecturalPrinciple, BlueprintComponent,
    ArchitectureLayer, ComplianceFramework
)


class TestArchitecturalPrinciple:
    def test_principle_to_dict(self):
        principle = ArchitecturalPrinciple(
            name="Security by Design",
            description="Security embedded from inception",
            aws_services=["IAM", "KMS"],
            compliance_refs=["ISO-A.14.2.1"]
        )
        d = principle.to_dict()
        assert d["principle"] == "Security by Design"
        assert "IAM" in d["aws_services"]
        assert "ISO-A.14.2.1" in d["compliance_refs"]


class TestBlueprintComponent:
    def test_component_to_dict(self):
        comp = BlueprintComponent(
            layer=ArchitectureLayer.NETWORK,
            component_name="Multi-Account VPC",
            aws_services=["VPC", "Transit Gateway"],
            description="Hub-and-spoke topology",
            mandatory=True,
            compliance_controls=["PCI-1.3"]
        )
        d = comp.to_dict()
        assert d["layer"] == "Network"
        assert d["mandatory"] is True
        assert "PCI-1.3" in d["compliance_controls"]


class TestArchitectureBlueprint:
    def setup_method(self):
        self.blueprint = ArchitectureBlueprint(
            organisation="FS Client",
            environment="production",
            compliance_frameworks=["ISO_27001", "PCI_DSS"]
        )

    def test_generate_returns_dict(self):
        result = self.blueprint.generate()
        assert isinstance(result, dict)

    def test_generate_includes_organisation(self):
        result = self.blueprint.generate()
        assert result["organisation"] == "FS Client"

    def test_generate_includes_environment(self):
        result = self.blueprint.generate()
        assert result["environment"] == "production"

    def test_generate_has_principles(self):
        result = self.blueprint.generate()
        assert len(result["architecture_principles"]) >= 5

    def test_generate_has_components(self):
        result = self.blueprint.generate()
        assert result["component_count"] > 0

    def test_generate_has_mandatory_components(self):
        result = self.blueprint.generate()
        assert result["mandatory_components"] > 0

    def test_components_grouped_by_layer(self):
        result = self.blueprint.generate()
        layers = result["components_by_layer"]
        assert "Network" in layers
        assert "Security" in layers
        assert "Identity & Access" in layers

    def test_validate_completeness_returns_dict(self):
        result = self.blueprint.validate_completeness()
        assert isinstance(result, dict)
        assert "is_complete" in result

    def test_validate_completeness_layers_covered(self):
        result = self.blueprint.validate_completeness()
        assert len(result["layers_covered"]) >= 4

    def test_validate_completeness_total_components(self):
        result = self.blueprint.validate_completeness()
        assert result["total_components"] > 5

    def test_compliance_coverage_returns_controls(self):
        result = self.blueprint.get_compliance_coverage()
        assert result["total_controls_referenced"] > 0
        assert len(result["control_coverage"]) > 0

    def test_pci_controls_in_coverage(self):
        result = self.blueprint.get_compliance_coverage()
        pci_controls = [k for k in result["control_coverage"] if k.startswith("PCI")]
        assert len(pci_controls) > 0

    def test_iso_controls_in_coverage(self):
        result = self.blueprint.get_compliance_coverage()
        iso_controls = [k for k in result["control_coverage"] if k.startswith("ISO")]
        assert len(iso_controls) > 0

    def test_deployment_guidelines_ordered_list(self):
        guidelines = self.blueprint.generate_deployment_guidelines()
        assert isinstance(guidelines, list)
        assert len(guidelines) >= 10
        assert guidelines[0].startswith("1.")

    def test_deployment_guidelines_mention_terraform(self):
        guidelines = self.blueprint.generate_deployment_guidelines()
        combined = " ".join(guidelines)
        assert "Terraform" in combined

    def test_deployment_guidelines_mention_cloudtrail(self):
        guidelines = self.blueprint.generate_deployment_guidelines()
        combined = " ".join(guidelines)
        assert "CloudTrail" in combined
