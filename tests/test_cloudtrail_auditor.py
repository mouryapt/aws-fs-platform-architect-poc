"""
Tests for cloudtrail_auditor.py
CloudTrail event analysis and compliance audit reporting.
"""

import pytest
from datetime import datetime, timedelta
from src.cloudtrail_auditor import (
    CloudTrailAuditor, CloudTrailEvent, AuditFinding, AuditReport,
    EventSeverity, EventCategory
)


def make_event(
    event_id="evt-001",
    event_name="DescribeInstances",
    event_source="ec2.amazonaws.com",
    user_type="IAMUser",
    user_arn="arn:aws:iam::123456789012:user/test-user",
    source_ip="192.168.1.1",
    region="eu-west-2",
    error_code=None,
    offset_minutes=0
):
    return CloudTrailEvent(
        event_id=event_id,
        event_time=datetime(2026, 3, 1, 12, 0) + timedelta(minutes=offset_minutes),
        event_name=event_name,
        event_source=event_source,
        user_identity_type=user_type,
        user_identity_arn=user_arn,
        source_ip=source_ip,
        aws_region=region,
        error_code=error_code,
    )


class TestCloudTrailEvent:
    def test_root_user_detected(self):
        evt = make_event(user_type="Root")
        assert evt.is_root_user is True

    def test_non_root_user(self):
        evt = make_event(user_type="IAMUser")
        assert evt.is_root_user is False

    def test_failed_event_detected(self):
        evt = make_event(error_code="AccessDenied")
        assert evt.is_failed is True

    def test_successful_event(self):
        evt = make_event(error_code=None)
        assert evt.is_failed is False

    def test_iam_event_detected(self):
        evt = make_event(event_source="iam.amazonaws.com")
        assert evt.is_iam_event is True

    def test_non_iam_event(self):
        evt = make_event(event_source="ec2.amazonaws.com")
        assert evt.is_iam_event is False

    def test_cloudtrail_event_detected(self):
        evt = make_event(event_source="cloudtrail.amazonaws.com")
        assert evt.is_cloudtrail_event is True


class TestAuditFinding:
    def test_finding_to_dict(self):
        finding = AuditFinding(
            finding_id="FIND-001",
            severity=EventSeverity.CRITICAL,
            category=EventCategory.ROOT_ACTIVITY,
            title="Root Usage",
            description="Root used",
            event_id="evt-001",
            event_time=datetime(2026, 3, 1),
            user_arn="arn:aws:iam::123:root",
            source_ip="1.2.3.4",
            remediation="Investigate",
            compliance_refs=["PCI-8.2.2"]
        )
        d = finding.to_dict()
        assert d["severity"] == "CRITICAL"
        assert d["finding_id"] == "FIND-001"
        assert "PCI-8.2.2" in d["compliance_refs"]


class TestAuditReport:
    def test_empty_report_no_findings(self):
        report = AuditReport("Test", datetime(2026, 1, 1), datetime(2026, 3, 1), 0)
        assert len(report.findings) == 0
        assert len(report.critical_findings) == 0

    def test_critical_findings_filtered(self):
        findings = [
            AuditFinding("F1", EventSeverity.CRITICAL, EventCategory.ROOT_ACTIVITY, "Critical", "Desc",
                         "e1", datetime.utcnow(), "arn", "1.2.3.4", "Fix"),
            AuditFinding("F2", EventSeverity.HIGH, EventCategory.IAM_CHANGE, "High", "Desc",
                         "e2", datetime.utcnow(), "arn", "1.2.3.4", "Fix"),
        ]
        report = AuditReport("Test", datetime(2026, 1, 1), datetime(2026, 3, 1), 10, findings=findings)
        assert len(report.critical_findings) == 1

    def test_findings_by_severity_counts(self):
        findings = [
            AuditFinding("F1", EventSeverity.CRITICAL, EventCategory.ROOT_ACTIVITY, "Critical", "D",
                         "e1", datetime.utcnow(), "arn", "ip", "Fix"),
            AuditFinding("F2", EventSeverity.HIGH, EventCategory.IAM_CHANGE, "High", "D",
                         "e2", datetime.utcnow(), "arn", "ip", "Fix"),
            AuditFinding("F3", EventSeverity.HIGH, EventCategory.NETWORK_CHANGE, "High2", "D",
                         "e3", datetime.utcnow(), "arn", "ip", "Fix"),
        ]
        report = AuditReport("Test", datetime(2026, 1, 1), datetime(2026, 3, 1), 10, findings=findings)
        by_sev = report.findings_by_severity
        assert by_sev["CRITICAL"] == 1
        assert by_sev["HIGH"] == 2

    def test_summary_generated(self):
        report = AuditReport("Test Org", datetime(2026, 1, 1), datetime(2026, 3, 1), 500)
        summary = report.summary()
        assert "Test Org" in summary
        assert "500" in summary


class TestCloudTrailAuditor:
    def setup_method(self):
        self.auditor = CloudTrailAuditor()

    def test_empty_events_returns_report(self):
        report = self.auditor.analyse_events([])
        assert report.events_analysed == 0

    def test_root_activity_generates_critical_finding(self):
        events = [make_event(user_type="Root", event_id="evt-root")]
        report = self.auditor.analyse_events(events)
        assert len(report.critical_findings) >= 1
        root_findings = [f for f in report.critical_findings if f.category == EventCategory.ROOT_ACTIVITY]
        assert len(root_findings) >= 1

    def test_cloudtrail_stoplog_generates_critical_finding(self):
        events = [make_event(
            event_name="StopLogging",
            event_source="cloudtrail.amazonaws.com",
            event_id="evt-ct"
        )]
        report = self.auditor.analyse_events(events)
        assert len(report.critical_findings) >= 1

    def test_cloudtrail_delete_trail_generates_critical_finding(self):
        events = [make_event(
            event_name="DeleteTrail",
            event_source="cloudtrail.amazonaws.com",
            event_id="evt-dt"
        )]
        report = self.auditor.analyse_events(events)
        assert any(f.category == EventCategory.CONFIG_CHANGE for f in report.critical_findings)

    def test_iam_create_user_generates_high_finding(self):
        events = [make_event(
            event_name="CreateUser",
            event_source="iam.amazonaws.com",
            event_id="evt-iam"
        )]
        report = self.auditor.analyse_events(events)
        iam_findings = [f for f in report.findings if f.category == EventCategory.IAM_CHANGE]
        assert len(iam_findings) >= 1

    def test_iam_attach_role_policy_generates_finding(self):
        events = [make_event(
            event_name="AttachRolePolicy",
            event_source="iam.amazonaws.com"
        )]
        report = self.auditor.analyse_events(events)
        assert any(f.category == EventCategory.IAM_CHANGE for f in report.findings)

    def test_failed_console_login_generates_medium_finding(self):
        events = [make_event(
            event_name="ConsoleLogin",
            event_source="signin.amazonaws.com",
            error_code="Failed authentication"
        )]
        report = self.auditor.analyse_events(events)
        login_findings = [f for f in report.findings if f.category == EventCategory.LOGIN]
        assert len(login_findings) >= 1

    def test_network_change_generates_finding(self):
        events = [make_event(event_name="CreateInternetGateway")]
        report = self.auditor.analyse_events(events)
        net_findings = [f for f in report.findings if f.category == EventCategory.NETWORK_CHANGE]
        assert len(net_findings) >= 1

    def test_delete_internet_gateway_generates_high_finding(self):
        events = [make_event(event_name="AttachInternetGateway")]
        report = self.auditor.analyse_events(events)
        net_findings = [f for f in report.findings if f.category == EventCategory.NETWORK_CHANGE]
        assert any(f.severity in (EventSeverity.HIGH, EventSeverity.MEDIUM) for f in net_findings)

    def test_normal_event_generates_no_findings(self):
        events = [make_event(event_name="DescribeInstances", event_source="ec2.amazonaws.com")]
        report = self.auditor.analyse_events(events)
        assert len(report.findings) == 0

    def test_multiple_events_all_analysed(self):
        events = [make_event(event_id=f"evt-{i}", offset_minutes=i) for i in range(10)]
        report = self.auditor.analyse_events(events)
        assert report.events_analysed == 10

    def test_cloudtrail_coverage_compliant_config(self):
        config = {
            "cloudtrail_multi_region": True,
            "cloudtrail_log_validation": True,
            "cloudtrail_s3_encrypted": True,
            "public_access_block_s3": True,
            "cloudtrail_cloudwatch": True,
        }
        result = self.auditor.check_cloudtrail_coverage(config)
        assert result["compliant"] is True
        assert len(result["failed_checks"]) == 0

    def test_cloudtrail_coverage_non_compliant_config(self):
        config = {
            "cloudtrail_multi_region": False,
            "cloudtrail_log_validation": False,
        }
        result = self.auditor.check_cloudtrail_coverage(config)
        assert result["compliant"] is False
        assert len(result["failed_checks"]) > 0
