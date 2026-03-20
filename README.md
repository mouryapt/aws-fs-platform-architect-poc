# AWS Financial Services Platform Architect POC

A demonstration of AWS infrastructure architecture capabilities for a regulated financial services environment.
This POC showcases the skills required for the Infrastructure/Cloud (AWS) Architect role at Sanderson FS Remote Client.

## What This POC Demonstrates

- **Multi-Account AWS Architecture**: Account vending patterns with Service Control Policies (SCPs)
- **PCI DSS CDE Isolation**: Cardholder Data Environment network segmentation using VPC design
- **ISO 27001 Control Validation**: Automated compliance checking against ISO 27001 controls
- **Transit Gateway Hub-and-Spoke**: Centralised network routing between accounts and VPCs
- **Lambda Serverless Cost Optimisation**: Event-driven workload patterns replacing EC2 batch jobs
- **EKS Containerisation**: Kubernetes cluster architecture for cloud-native workloads
- **CloudTrail Audit Logging**: Centralised compliance audit trail across all AWS accounts
- **Terraform IaC Governance**: Module library with policy-as-code validation
- **Reference Architecture Generation**: Programmatic blueprint and standards documentation

## Architecture Overview

```
Management Account
       |
       +-- Transit Gateway (Hub)
       |         |
       |    +----+----+----+
       |    |         |    |
  Shared   Prod     Dev   CDE (PCI DSS)
 Services  VPC      VPC      VPC
  VPC      /24      /24      /24 (isolated)
```

### Network Segmentation (PCI DSS)
- **CDE VPC**: Isolated VPC for cardholder data — no internet gateway, VPN-only access
- **Production VPC**: Application workloads with WAF, NACLs, restricted egress
- **Shared Services VPC**: CloudTrail, Config, Security Hub, centralised logging
- **Transit Gateway**: Hub-and-spoke routing with SCP-enforced route restrictions

## Repository Structure

```
aws-fs-platform-architect-poc/
├── README.md
├── requirements.txt
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── vpc_architecture.py         # VPC design and CDE isolation logic
│   ├── compliance_validator.py     # ISO 27001 / PCI DSS compliance checks
│   ├── cost_optimiser.py           # EC2/Lambda cost analysis and recommendations
│   ├── architecture_blueprint.py   # Reference architecture generator
│   └── cloudtrail_auditor.py       # CloudTrail log analysis and reporting
├── tests/
│   ├── __init__.py
│   ├── test_vpc_architecture.py
│   ├── test_compliance_validator.py
│   ├── test_cost_optimiser.py
│   ├── test_architecture_blueprint.py
│   └── test_cloudtrail_auditor.py
├── terraform/
│   ├── main.tf                     # Root module
│   ├── variables.tf
│   ├── outputs.tf
│   └── modules/
│       ├── vpc/
│       ├── transit_gateway/
│       └── cde_isolation/
└── diagrams/
    └── architecture_overview.md
```

## Running the POC

### Prerequisites
```bash
pip install -r requirements.txt
```

### Run Tests
```bash
pytest tests/ -v --tb=short
```

### Generate Architecture Blueprint
```python
from src.architecture_blueprint import ArchitectureBlueprint

blueprint = ArchitectureBlueprint(
    organisation="FS Client",
    environment="production",
    compliance_frameworks=["PCI_DSS", "ISO_27001"]
)
report = blueprint.generate()
print(report)
```

### Run Compliance Validation
```python
from src.compliance_validator import ComplianceValidator

validator = ComplianceValidator()
results = validator.validate_all(config={
    "vpc_flow_logs_enabled": True,
    "cloudtrail_enabled": True,
    "mfa_enabled": True,
    "encryption_at_rest": True,
    "cde_isolated": True
})
print(results.summary())
```

## Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| CDE VPC isolation | PCI DSS requirement 1.3 — restrict inbound and outbound traffic to cardholder data |
| Transit Gateway hub-and-spoke | Centralised routing control, eliminates VPC peering mesh complexity |
| CloudTrail in all regions | ISO 27001 A.12.4.1 — event logging for all management events |
| Lambda for batch workloads | Cost optimisation — eliminates always-on EC2 instances for periodic jobs |
| Terraform modules | Governance — repeatable, versioned infrastructure with policy-as-code validation |

## Compliance Framework Coverage

### PCI DSS Requirements Addressed
- Req 1: Network segmentation and CDE boundary controls
- Req 2: Vendor defaults removed via Terraform baseline hardening
- Req 3: Encryption at rest (KMS) for all data stores
- Req 7: IAM least-privilege access controls
- Req 10: CloudTrail audit logging for all cardholder data access

### ISO 27001 Controls Addressed
- A.9: Access control via IAM and SCPs
- A.12.4: Logging and monitoring via CloudTrail and Config
- A.13: Network security via VPC design and Transit Gateway
- A.14: Secure system development via Terraform IaC

## Author
Mourya Padmanabhuni — AWS Infrastructure Architect
[GitHub](https://github.com/mouryapt) | [LinkedIn](https://www.linkedin.com/in/mourya-padmanabhuni/)
