"""
Tests for cost_optimiser.py
AWS cost optimisation analysis.
"""

import pytest
from src.cost_optimiser import (
    CostOptimiser, Ec2Instance, RightSizingRecommendation,
    LambdaMigrationOption, ReservedInstanceAnalysis, WorkloadPattern
)


def make_instance(
    instance_id="i-001",
    instance_type="m5.xlarge",
    region="eu-west-2",
    monthly_cost=150.0,
    avg_cpu=0.10,
    avg_mem=0.30,
    pattern=WorkloadPattern.CONTINUOUS
):
    return Ec2Instance(
        instance_id=instance_id,
        instance_type=instance_type,
        region=region,
        monthly_cost_usd=monthly_cost,
        avg_cpu_utilisation=avg_cpu,
        avg_memory_utilisation=avg_mem,
        workload_pattern=pattern
    )


class TestEc2Instance:
    def test_underutilised_when_cpu_below_20pct(self):
        inst = make_instance(avg_cpu=0.10)
        assert inst.is_underutilised is True

    def test_not_underutilised_when_cpu_above_20pct(self):
        inst = make_instance(avg_cpu=0.50)
        assert inst.is_underutilised is False

    def test_ri_eligible_for_continuous_workload(self):
        inst = make_instance(pattern=WorkloadPattern.CONTINUOUS)
        assert inst.ri_eligible is True

    def test_not_ri_eligible_for_scheduled(self):
        inst = make_instance(pattern=WorkloadPattern.SCHEDULED)
        assert inst.ri_eligible is False

    def test_lambda_candidate_for_scheduled(self):
        inst = make_instance(pattern=WorkloadPattern.SCHEDULED)
        assert inst.lambda_candidate is True

    def test_lambda_candidate_for_event_driven(self):
        inst = make_instance(pattern=WorkloadPattern.EVENT_DRIVEN)
        assert inst.lambda_candidate is True

    def test_not_lambda_candidate_for_continuous(self):
        inst = make_instance(pattern=WorkloadPattern.CONTINUOUS)
        assert inst.lambda_candidate is False

    def test_annual_cost(self):
        inst = make_instance(monthly_cost=100.0)
        assert inst.annual_cost_usd == 1200.0


class TestRightSizingRecommendation:
    def test_monthly_saving_calculated(self):
        rec = RightSizingRecommendation("i-001", "m5.xlarge", "m5.large", 150.0, 75.0, "Low CPU")
        assert rec.monthly_saving == 75.0

    def test_annual_saving_calculated(self):
        rec = RightSizingRecommendation("i-001", "m5.xlarge", "m5.large", 150.0, 75.0, "Low CPU")
        assert rec.annual_saving == 900.0

    def test_saving_percentage(self):
        rec = RightSizingRecommendation("i-001", "m5.xlarge", "m5.large", 150.0, 75.0, "Low CPU")
        assert rec.saving_percentage == 50.0


class TestLambdaMigrationOption:
    def test_monthly_saving_positive(self):
        opt = LambdaMigrationOption("i-001", 100.0, 5.0, 1000, 30.0, 512)
        assert opt.monthly_saving == pytest.approx(95.0)

    def test_is_cost_effective(self):
        opt = LambdaMigrationOption("i-001", 100.0, 5.0, 1000, 30.0, 512)
        assert opt.is_cost_effective is True

    def test_not_cost_effective_when_lambda_costs_more(self):
        opt = LambdaMigrationOption("i-001", 5.0, 100.0, 1000, 30.0, 512)
        assert opt.is_cost_effective is False

    def test_saving_percentage(self):
        opt = LambdaMigrationOption("i-001", 100.0, 0.0, 1000, 30.0, 512)
        assert opt.saving_percentage == 100.0


class TestReservedInstanceAnalysis:
    def test_monthly_saving_1yr(self):
        ri = ReservedInstanceAnalysis("m5.xlarge", "eu-west-2", 2, 300.0, 180.0, 120.0)
        assert ri.monthly_saving_1yr == 120.0

    def test_monthly_saving_3yr(self):
        ri = ReservedInstanceAnalysis("m5.xlarge", "eu-west-2", 2, 300.0, 180.0, 120.0)
        assert ri.monthly_saving_3yr == 180.0

    def test_saving_pct_1yr(self):
        ri = ReservedInstanceAnalysis("m5.xlarge", "eu-west-2", 2, 300.0, 180.0, 120.0)
        assert ri.saving_pct_1yr == pytest.approx(40.0)

    def test_annual_saving_1yr(self):
        ri = ReservedInstanceAnalysis("m5.xlarge", "eu-west-2", 2, 300.0, 180.0, 120.0)
        assert ri.annual_saving_1yr == 1440.0


class TestCostOptimiser:
    def setup_method(self):
        self.optimiser = CostOptimiser()

    def test_right_sizing_identifies_underutilised(self):
        instances = [make_instance("i-001", "m5.xlarge", avg_cpu=0.08, monthly_cost=150.0)]
        recs = self.optimiser.analyse_right_sizing(instances)
        assert len(recs) == 1
        assert recs[0].instance_id == "i-001"

    def test_right_sizing_skips_normal_utilisation(self):
        instances = [make_instance("i-002", "m5.xlarge", avg_cpu=0.60)]
        recs = self.optimiser.analyse_right_sizing(instances)
        assert len(recs) == 0

    def test_right_sizing_skips_unknown_instance_type(self):
        instances = [make_instance("i-003", "z1d.large", avg_cpu=0.05)]
        recs = self.optimiser.analyse_right_sizing(instances)
        assert len(recs) == 0

    def test_lambda_migration_identifies_scheduled_workloads(self):
        instances = [make_instance("i-001", pattern=WorkloadPattern.SCHEDULED, monthly_cost=100.0)]
        options = self.optimiser.analyse_lambda_migrations(instances)
        assert len(options) == 1

    def test_lambda_migration_skips_continuous_workloads(self):
        instances = [make_instance("i-001", pattern=WorkloadPattern.CONTINUOUS)]
        options = self.optimiser.analyse_lambda_migrations(instances)
        assert len(options) == 0

    def test_ri_analysis_groups_by_type(self):
        instances = [
            make_instance("i-001", "m5.large", pattern=WorkloadPattern.CONTINUOUS, monthly_cost=80.0),
            make_instance("i-002", "m5.large", pattern=WorkloadPattern.CONTINUOUS, monthly_cost=80.0),
        ]
        analyses = self.optimiser.analyse_reserved_instances(instances)
        assert len(analyses) == 1
        assert analyses[0].instance_count == 2

    def test_ri_analysis_shows_40pct_saving_1yr(self):
        instances = [make_instance("i-001", monthly_cost=100.0, pattern=WorkloadPattern.CONTINUOUS)]
        analyses = self.optimiser.analyse_reserved_instances(instances)
        assert analyses[0].saving_pct_1yr == pytest.approx(40.0)

    def test_generate_summary_totals(self):
        instances = [
            make_instance("i-001", "m5.xlarge", avg_cpu=0.05, monthly_cost=150.0, pattern=WorkloadPattern.CONTINUOUS),
        ]
        right_sizing = self.optimiser.analyse_right_sizing(instances)
        lambda_migs = self.optimiser.analyse_lambda_migrations(instances)
        ri = self.optimiser.analyse_reserved_instances(instances)
        summary = self.optimiser.generate_summary(instances, right_sizing, lambda_migs, ri)
        assert summary["total_instances"] == 1
        assert summary["current_monthly_cost_usd"] == 150.0
        assert summary["potential_saving_percentage"] > 0
