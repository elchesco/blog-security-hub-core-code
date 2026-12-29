"""Section "Menos ruido": which OCSF fields automation rule criteria accept.
Enables core in us-east-1, tries one rule per field, deletes them, disables.
"""
import json
import boto3
from botocore.exceptions import ClientError
sh = boto3.client("securityhub", region_name="us-east-1")
act = [{"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"Comment": "probe"}}]
S = lambda f, v, c="EQUALS": {"StringFilters": [{"FieldName": f, "Filter": {"Value": v, "Comparison": c}}]}
N = lambda f, **kw: {"NumberFilters": [{"FieldName": f, "Filter": kw}]}
cases = {
    "vendor_attributes.severity": S("vendor_attributes.severity", "Low"),
    "vendor_attributes.severity_id": N("vendor_attributes.severity_id", Lte=2),
    "confidence_score": N("confidence_score", Lte=50),
    "vulnerabilities.cve.cvss.base_score": N("vulnerabilities.cve.cvss.base_score", Gte=9),
    "resources.tags": {"MapFilters": [{"FieldName": "resources.tags", "Filter": {"Key": "env", "Value": "sandbox", "Comparison": "EQUALS"}}]},
    "metadata.product.name": S("metadata.product.name", "GuardDuty"),
    "finding_info.types": S("finding_info.types", "Recon", "PREFIX"),
    "compliance.status": S("compliance.status", "FAILED"),
    "cloud.account.uid": S("cloud.account.uid", "111122223333"),
    "resources.type": S("resources.type", "AWS::EC2::Instance"),
    "vulnerabilities.is_exploit_available": {"BooleanFilters": [{"FieldName": "vulnerabilities.is_exploit_available", "Filter": {"Value": True}}]},
    "finding_info.first_seen_time_dt": {"DateFilters": [{"FieldName": "finding_info.first_seen_time_dt", "Filter": {"DateRange": {"Value": 30, "Unit": "DAYS", "Comparison": "OLDER_THAN"}}}]},
}
sh.enable_security_hub_v2(SecurityHubPlan="SECURITYHUB")
arns = []
try:
    for i, (name, f) in enumerate(cases.items()):
        crit = {"OcsfFindingCriteria": {"CompositeFilters": [dict(f, Operator="AND")], "CompositeOperator": "AND"}}
        try:
            r = sh.create_automation_rule_v2(RuleName=f"probe-{i}", Description="probe", RuleOrder=200.0 + i, Criteria=crit, Actions=act)
            arns.append(r["RuleArn"]); print(json.dumps({"field": name, "result": "OK"}))
        except ClientError as e:
            print(json.dumps({"field": name, "result": e.response["Error"]["Message"]}))
    for label, a in [("severity_id action", {"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"SeverityId": 5}}),
                     ("status_id action", {"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"StatusId": 3}})]:
        crit = {"OcsfFindingCriteria": {"CompositeFilters": [dict(cases["resources.tags"], Operator="AND")], "CompositeOperator": "AND"}}
        try:
            r = sh.create_automation_rule_v2(RuleName="probe-act", Description="probe", RuleOrder=300.0 + len(arns), Criteria=crit, Actions=[a])
            arns.append(r["RuleArn"]); print(json.dumps({"action": label, "result": "OK"}))
        except ClientError as e:
            print(json.dumps({"action": label, "result": e.response["Error"]["Message"]}))
finally:
    for a in arns:
        sh.delete_automation_rule_v2(Identifier=a)
    sh.disable_security_hub_v2()
    print(json.dumps({"cleanup": f"{len(arns)} rules deleted, hub disabled"}))
