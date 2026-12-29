"""Section "Menos ruido": which characters an automation rule Description accepts.
Enables core in us-east-1, tries each description, deletes what it created, disables.
"""
import json, sys
import boto3
from botocore.exceptions import ClientError
sys.path.insert(0, ".")
sh = boto3.client("securityhub", region_name="us-east-1")
crit = {"OcsfFindingCriteria": {"CompositeFilters": [{"NumberFilters": [{"FieldName": "severity_id", "Filter": {"Lte": 2}}], "Operator": "AND"}], "CompositeOperator": "AND"}}
act = [{"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"StatusId": 3, "Comment": "probe"}}]
cases = ["plain words only", "with=equals", "with, comma", "with: colon", "with.period", "with-hyphen", "with_underscore", "with (parens)", "with/slash", "acentuación"]
sh.enable_security_hub_v2(SecurityHubPlan="SECURITYHUB")
arns = []
try:
    for i, d in enumerate(cases):
        try:
            r = sh.create_automation_rule_v2(RuleName=f"probe-{i}", Description=d, RuleOrder=100.0 + i, Criteria=crit, Actions=act)
            arns.append(r["RuleArn"]); print(json.dumps({"description": d, "result": "OK"}, ensure_ascii=False))
        except ClientError as e:
            print(json.dumps({"description": d, "result": e.response["Error"]["Message"]}, ensure_ascii=False))
finally:
    for a in arns:
        sh.delete_automation_rule_v2(Identifier=a)
    sh.disable_security_hub_v2()
    print(json.dumps({"cleanup": f"{len(arns)} rules deleted, hub disabled"}))
