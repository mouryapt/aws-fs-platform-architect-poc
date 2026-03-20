"""
cost_optimiser.py
=================
AWS cost optimisation analysis for Financial Services infrastructure.

Demonstrates:
- EC2 right-sizing recommendations
- Lambda vs EC2 cost comparison for batch workloads
- Reserved Instance savings analysis
- Cost efficiency reporting for architecture review
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class WorkloadPattern(Enum):
    CONTINUOUS = "continuous"     # Always-on workloads → EC2 RI
    SCHEDULED = "scheduled"       # Scheduled batch → Lambda or Fargate
    BURST = "burst"               # Unpredictable spikes → Lambda + EC2 RI
    EVENT_DRIVEN = "event_driven" # Event-triggered → Lambda


@dataclass
class Ec2Instance:
    """Represents an EC2 instance for cost analysis."""
    instance_id: str
    instance_type: str
    region: str
    monthly_cost_usd: float
    avg_cpu_utilisation: float  # 0.0 to 1.0
    avg_memory_utilisation: float  # 0.0 to 1.0
    workload_pattern: WorkloadPattern
    hours_per_month: int = 730  # Full month

    @property
    def is_underutilised(self) -> bool:
        """Instance is underutilised if CPU avg < 20%."""
        return self.avg_cpu_utilisation < 0.20

    @property
    def ri_eligible(self) -> bool:
        """Eligible for Reserved Instance if always-on."""
        return self.workload_pattern == WorkloadPattern.CONTINUOUS

    @property
    def lambda_candidate(self) -> bool:
        """Candidate for Lambda migration if scheduled/event-driven."""
        return self.workload_pattern in (WorkloadPattern.SCHEDULED, WorkloadPattern.EVENT_DRIVEN)

    @property
    def annual_cost_usd(self) -> float:
        return self.monthly_cost_usd * 12


@dataclass
class RightSizingRecommendation:
    """A right-sizing recommendation for an EC2 instance."""
    instance_id: str
    current_type: str
    recommended_type: str
    current_monthly_cost: float
    recommended_monthly_cost: float
    reason: str

    @property
    def monthly_saving(self) -> float:
        return self.current_monthly_cost - self.recommended_monthly_cost

    @property
    def annual_saving(self) -> float:
        return self.monthly_saving * 12

    @property
    def saving_percentage(self) -> float:
        if self.current_monthly_cost == 0:
            return 0.0
        return (self.monthly_saving / self.current_monthly_cost) * 100


@dataclass
class LambdaMigrationOption:
    """Analysis of migrating an EC2 batch workload to Lambda."""
    instance_id: str
    current_ec2_monthly_cost: float
    estimated_lambda_monthly_cost: float
    estimated_executions_per_month: int
    avg_duration_seconds: float
    memory_mb: int

    @property
    def monthly_saving(self) -> float:
        return self.current_ec2_monthly_cost - self.estimated_lambda_monthly_cost

    @property
    def annual_saving(self) -> float:
        return self.monthly_saving * 12

    @property
    def saving_percentage(self) -> float:
        if self.current_ec2_monthly_cost == 0:
            return 0.0
        return (self.monthly_saving / self.current_ec2_monthly_cost) * 100

    @property
    def is_cost_effective(self) -> bool:
        return self.monthly_saving > 0


@dataclass
class ReservedInstanceAnalysis:
    """RI savings analysis for a set of EC2 instances."""
    instance_type: str
    region: str
    instance_count: int
    on_demand_monthly_cost: float
    ri_1yr_monthly_cost: float
    ri_3yr_monthly_cost: float

    @property
    def monthly_saving_1yr(self) -> float:
        return self.on_demand_monthly_cost - self.ri_1yr_monthly_cost

    @property
    def monthly_saving_3yr(self) -> float:
        return self.on_demand_monthly_cost - self.ri_3yr_monthly_cost

    @property
    def annual_saving_1yr(self) -> float:
        return self.monthly_saving_1yr * 12

    @property
    def saving_pct_1yr(self) -> float:
        if self.on_demand_monthly_cost == 0:
            return 0.0
        return (self.monthly_saving_1yr / self.on_demand_monthly_cost) * 100

    @property
    def saving_pct_3yr(self) -> float:
        if self.on_demand_monthly_cost == 0:
            return 0.0
        return (self.monthly_saving_3yr / self.on_demand_monthly_cost) * 100


class CostOptimiser:
    """
    Analyses AWS infrastructure costs and produces optimisation recommendations.

    Covers:
    1. EC2 right-sizing based on utilisation metrics
    2. Lambda migration candidates for batch workloads
    3. Reserved Instance savings analysis
    4. Total cost optimisation summary
    """

    # Simplified instance type hierarchy for right-sizing
    INSTANCE_DOWNSIZE_MAP = {
        "m5.2xlarge": "m5.xlarge",
        "m5.xlarge": "m5.large",
        "m5.large": "m5.medium",
        "m5.4xlarge": "m5.2xlarge",
        "c5.2xlarge": "c5.xlarge",
        "c5.xlarge": "c5.large",
        "r5.2xlarge": "r5.xlarge",
        "r5.xlarge": "r5.large",
        "t3.xlarge": "t3.large",
        "t3.large": "t3.medium",
        "t3.medium": "t3.small",
    }

    # Simplified cost ratios: smaller instance = ~50% of larger
    DOWNSIZE_COST_RATIO = 0.50

    def analyse_right_sizing(self, instances: List[Ec2Instance]) -> List[RightSizingRecommendation]:
        """Identify underutilised EC2 instances and recommend smaller sizes."""
        recommendations = []
        for instance in instances:
            if instance.is_underutilised and instance.instance_type in self.INSTANCE_DOWNSIZE_MAP:
                recommended_type = self.INSTANCE_DOWNSIZE_MAP[instance.instance_type]
                recommended_cost = instance.monthly_cost_usd * self.DOWNSIZE_COST_RATIO
                recommendations.append(RightSizingRecommendation(
                    instance_id=instance.instance_id,
                    current_type=instance.instance_type,
                    recommended_type=recommended_type,
                    current_monthly_cost=instance.monthly_cost_usd,
                    recommended_monthly_cost=recommended_cost,
                    reason=f"Avg CPU {instance.avg_cpu_utilisation*100:.0f}% — downsize to {recommended_type}"
                ))
        return recommendations

    def analyse_lambda_migrations(self, instances: List[Ec2Instance]) -> List[LambdaMigrationOption]:
        """Identify batch EC2 workloads that would be cheaper as Lambda."""
        options = []
        for instance in instances:
            if not instance.lambda_candidate:
                continue
            # Estimate Lambda cost: $0.0000166667 per GB-second + $0.20 per 1M requests
            memory_gb = 0.512  # Default 512MB
            executions = 1000  # Conservative estimate per month
            avg_duration = 30  # 30 seconds average
            gb_seconds = memory_gb * avg_duration * executions
            lambda_cost = (gb_seconds * 0.0000166667) + (executions / 1_000_000 * 0.20)

            options.append(LambdaMigrationOption(
                instance_id=instance.instance_id,
                current_ec2_monthly_cost=instance.monthly_cost_usd,
                estimated_lambda_monthly_cost=round(lambda_cost, 4),
                estimated_executions_per_month=executions,
                avg_duration_seconds=avg_duration,
                memory_mb=512
            ))
        return options

    def analyse_reserved_instances(self, instances: List[Ec2Instance]) -> List[ReservedInstanceAnalysis]:
        """Analyse RI savings for always-on EC2 instances."""
        # Group RI-eligible instances by type
        ri_eligible = [i for i in instances if i.ri_eligible]
        type_groups: Dict[str, List[Ec2Instance]] = {}
        for instance in ri_eligible:
            key = f"{instance.instance_type}-{instance.region}"
            type_groups.setdefault(key, []).append(instance)

        analyses = []
        for key, group in type_groups.items():
            total_on_demand = sum(i.monthly_cost_usd for i in group)
            analyses.append(ReservedInstanceAnalysis(
                instance_type=group[0].instance_type,
                region=group[0].region,
                instance_count=len(group),
                on_demand_monthly_cost=total_on_demand,
                ri_1yr_monthly_cost=total_on_demand * 0.60,   # ~40% saving for 1yr RI
                ri_3yr_monthly_cost=total_on_demand * 0.40,   # ~60% saving for 3yr RI
            ))
        return analyses

    def generate_summary(
        self,
        instances: List[Ec2Instance],
        right_sizing: List[RightSizingRecommendation],
        lambda_migrations: List[LambdaMigrationOption],
        ri_analyses: List[ReservedInstanceAnalysis]
    ) -> Dict:
        """Generate a cost optimisation executive summary."""
        total_current = sum(i.monthly_cost_usd for i in instances)
        right_sizing_saving = sum(r.monthly_saving for r in right_sizing)
        lambda_saving = sum(l.monthly_saving for l in lambda_migrations if l.is_cost_effective)
        ri_saving_1yr = sum(r.monthly_saving_1yr for r in ri_analyses)

        total_potential_saving = right_sizing_saving + lambda_saving + ri_saving_1yr
        saving_pct = (total_potential_saving / total_current * 100) if total_current > 0 else 0

        return {
            "total_instances": len(instances),
            "current_monthly_cost_usd": round(total_current, 2),
            "current_annual_cost_usd": round(total_current * 12, 2),
            "right_sizing_recommendations": len(right_sizing),
            "right_sizing_monthly_saving_usd": round(right_sizing_saving, 2),
            "lambda_migration_candidates": len([l for l in lambda_migrations if l.is_cost_effective]),
            "lambda_monthly_saving_usd": round(lambda_saving, 2),
            "ri_eligible_instance_types": len(ri_analyses),
            "ri_monthly_saving_1yr_usd": round(ri_saving_1yr, 2),
            "total_potential_monthly_saving_usd": round(total_potential_saving, 2),
            "total_potential_annual_saving_usd": round(total_potential_saving * 12, 2),
            "potential_saving_percentage": round(saving_pct, 1),
        }
