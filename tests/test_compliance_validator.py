"""
Tests for compliance_validator.py
ISO 27001 and PCI DSS compliance validation.
"""

import pytest
from src.compliance_validator import (
    ComplianceValidator, ComplianceReport, ControlResult,
    ComplianceFramework, ControlStatus
)


FULL_COMPLIANT_CONFIG = {
    "organisation": "FS Client",
    "environment": "production",
    "vpc_flow_logs_enabled": True,
    "cloudtrail_enabled": True,
    "cloudtrail_multi_region": True,
    "cloudtrail_log_validation": True,
    "mfa_enabled": True,
    "root_mfa_enabled": True,
    "encryption_at_rest": True,
    "encryption_in_transit": True,
    "cde_isolated": True,
    "cde_no_internet_gateway": True,
    "iam_least_privilege": True,
    "password_policy_enabled": True,
    "security_hub_enabled": True,
    "config_enabled": True,
    "nacl_default_deny": True,
    "public_access_block_s3": True,
    "kms_key_rotation": True,
    "guardduty_enabled": True,
}

EMPTY_CONFIG = {
    "organisation": "Test",
    "environment": "test",
}


class TestControlResult:
    def test_passed_control(self):
        cr = ControlResult("TEST-1", "Test Control", ComplianceFramework.ISO_27001, ControlStatus.PASS, "Evidence")
        assert cr.passed is True
        assert cr.failed is False

    def test_failed_control(self):
        cr = ControlResult("TEST-2", "Failed Control", ComplianceFramework.PCI_DSS, ControlStatus.FAIL, "Missing", "Fix it")
        assert cr.failed is True
        assert cr.passed is False

    def test_na_control(self):
        cr = ControlResult("TEST-3", "N/A Control", ComplianceFramework.ISO_27001, ControlStatus.NOT_APPLICABLE, "Not in scope")
        assert cr.passed is False
        assert cr.failed is False


class TestComplianceReport:
    def test_empty_report(self):
        report = ComplianceReport("Test Org", "test")
        assert report.total_controls == 0
        assert report.passed_controls == 0
        assert report.failed_controls == 0

    def test_compliance_percentage_all_pass(self):
        results = [
            ControlResult(f"C-{i}", f"Control {i}", ComplianceFramework.ISO_27001, ControlStatus.PASS, "OK")
            for i in range(5)
        ]
        report = ComplianceReport("Test", "prod", results=results)
        assert report.compliance_percentage == 100.0

    def test_compliance_percentage_all_fail(self):
        results = [
            ControlResult(f"C-{i}", f"Control {i}", ComplianceFramework.PCI_DSS, ControlStatus.FAIL, "Missing")
            for i in range(4)
        ]
        report = ComplianceReport("Test", "prod", results=results)
        assert report.compliance_percentage == 0.0

    def test_compliance_percentage_mixed(self):
        results = [
            ControlResult("C-1", "Pass", ComplianceFramework.ISO_27001, ControlStatus.PASS, "OK"),
            ControlResult("C-2", "Fail", ComplianceFramework.ISO_27001, ControlStatus.FAIL, "Missing"),
        ]
        report = ComplianceReport("Test", "prod", results=results)
        assert report.compliance_percentage == 50.0

    def test_critical_failures_listed(self):
        results = [
            ControlResult("C-1", "Pass", ComplianceFramework.ISO_27001, ControlStatus.PASS, "OK"),
            ControlResult("C-2", "Fail", ComplianceFramework.PCI_DSS, ControlStatus.FAIL, "Missing"),
        ]
        report = ComplianceReport("Test", "prod", results=results)
        assert len(report.critical_failures) == 1

    def test_filter_by_framework(self):
        results = [
            ControlResult("ISO-1", "ISO Control", ComplianceFramework.ISO_27001, ControlStatus.PASS, "OK"),
            ControlResult("PCI-1", "PCI Control", ComplianceFramework.PCI_DSS, ControlStatus.PASS, "OK"),
        ]
        report = ComplianceReport("Test", "prod", results=results)
        iso_results = report.by_framework(ComplianceFramework.ISO_27001)
        assert len(iso_results) == 1
        assert iso_results[0].control_id == "ISO-1"

    def test_summary_string_generated(self):
        results = [
            ControlResult("C-1", "Control", ComplianceFramework.ISO_27001, ControlStatus.PASS, "OK"),
        ]
        report = ComplianceReport("Test Org", "production", results=results)
        summary = report.summary()
        assert "Test Org" in summary
        assert "production" in summary


class TestComplianceValidator:
    def setup_method(self):
        self.validator = ComplianceValidator()

    def test_validate_all_returns_report(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        assert isinstance(report, ComplianceReport)

    def test_validate_all_generates_multiple_controls(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        assert report.total_controls > 10

    def test_full_compliant_config_high_score(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        assert report.compliance_percentage >= 90.0

    def test_empty_config_low_score(self):
        report = self.validator.validate_all(EMPTY_CONFIG)
        assert report.compliance_percentage < 30.0

    def test_cloudtrail_control_fails_when_disabled(self):
        config = {**FULL_COMPLIANT_CONFIG, "cloudtrail_enabled": False}
        report = self.validator.validate_all(config)
        failed = [r for r in report.results if "CloudTrail" in r.control_name or "logging" in r.control_name.lower()]
        assert any(r.failed for r in failed)

    def test_mfa_control_fails_when_disabled(self):
        config = {**FULL_COMPLIANT_CONFIG, "mfa_enabled": False}
        report = self.validator.validate_all(config)
        mfa_controls = [r for r in report.results if "MFA" in r.control_name or "log-on" in r.control_name.lower() or "multi-factor" in r.control_name.lower()]
        assert any(r.failed for r in mfa_controls)

    def test_cde_isolation_control_fails_when_not_isolated(self):
        config = {**FULL_COMPLIANT_CONFIG, "cde_isolated": False, "cde_no_internet_gateway": False}
        report = self.validator.validate_all(config)
        cde_controls = [r for r in report.results if "CDE" in r.control_name or "cardholder" in r.control_name.lower() or "public access" in r.control_name.lower()]
        assert any(r.failed for r in cde_controls)

    def test_encryption_control_fails_when_disabled(self):
        config = {**FULL_COMPLIANT_CONFIG, "encryption_at_rest": False}
        report = self.validator.validate_all(config)
        enc_controls = [r for r in report.results if "Encrypt" in r.control_name]
        assert any(r.failed for r in enc_controls)

    def test_remediation_provided_for_failed_controls(self):
        report = self.validator.validate_all(EMPTY_CONFIG)
        failed = [r for r in report.results if r.failed]
        assert all(r.remediation is not None for r in failed)

    def test_iso_27001_controls_present(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        iso_controls = report.by_framework(ComplianceFramework.ISO_27001)
        assert len(iso_controls) >= 5

    def test_pci_dss_controls_present(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        pci_controls = report.by_framework(ComplianceFramework.PCI_DSS)
        assert len(pci_controls) >= 5

    def test_organisation_set_in_report(self):
        report = self.validator.validate_all(FULL_COMPLIANT_CONFIG)
        assert report.organisation == "FS Client"

    def test_guardduty_control_fails_when_disabled(self):
        config = {**FULL_COMPLIANT_CONFIG, "guardduty_enabled": False}
        report = self.validator.validate_all(config)
        gd_controls = [r for r in report.results if "GuardDuty" in r.control_name or "intrusion" in r.control_name.lower() or "Vulnerability" in r.control_name]
        assert any(r.failed for r in gd_controls)
