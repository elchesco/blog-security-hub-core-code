"""Security Hub core + Config-to-CloudWatch-Logs lab. One JSON line per event.

    python lab.py essentials-default   # us-west-1: enable WITHOUT plan, inspect, disable
    python lab.py core                 # us-east-1: enable core explicitly, aggregator, 2 rules, cleanup
    python lab.py config               # us-west-2: recorder for SGs, CIs to CloudWatch Logs, Insights query, cleanup

Every phase cleans up after itself, also on errors.
"""

import json
import sys
import time
import uuid

import boto3
from botocore.exceptions import ClientError

T0 = time.time()
ACCOUNT = boto3.client("sts").get_caller_identity()["Account"]


def log(event, **kw):
    print(json.dumps({"t": round(time.time() - T0, 1), "event": event, **kw}, default=str), flush=True)


def err(e):
    return {"code": e.response["Error"]["Code"], "message": e.response["Error"].get("Message")}


def clean(resp):
    resp.pop("ResponseMetadata", None)
    return resp


def essentials_default():
    sh = boto3.client("securityhub", region_name="us-west-1")
    try:
        log("enable_without_plan", response=clean(sh.enable_security_hub_v2()))
        log("describe", response=clean(sh.describe_security_hub_v2()))
        log("free_trial", response=clean(sh.list_free_trial_statuses_v2()))
    finally:
        try:
            log("disable", response=clean(sh.disable_security_hub_v2()))
        except ClientError as e:
            log("disable_error", **err(e))
        try:
            log("describe_after_disable", response=clean(sh.describe_security_hub_v2()))
        except ClientError as e:
            log("describe_after_disable", **err(e))


RULE_SUPPRESS = {
    "RuleName": "suppress-sandbox-low",
    "Description": "Low and informational findings on sandbox resources are suppressed",
    "RuleOrder": 10.0,
    "Criteria": {"OcsfFindingCriteria": {
        "CompositeFilters": [
            {"MapFilters": [{"FieldName": "resources.tags", "Filter": {"Key": "env", "Value": "sandbox", "Comparison": "EQUALS"}}]},
            {"NumberFilters": [{"FieldName": "vendor_attributes.severity_id", "Filter": {"Lte": 2}}]},
        ],
        "CompositeOperator": "AND",
    }},
    "Actions": [{"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"StatusId": 3, "Comment": "Auto suppressed, low severity in sandbox"}}],
}

RULE_ESCALATE = {
    "RuleName": "escalate-exploitable-cves",
    "Description": "CVEs with a known exploit and an available fix are raised to critical",
    "RuleOrder": 20.0,
    "Criteria": {"OcsfFindingCriteria": {
        "CompositeFilters": [{
            "BooleanFilters": [
                {"FieldName": "vulnerabilities.is_exploit_available", "Filter": {"Value": True}},
                {"FieldName": "vulnerabilities.is_fix_available", "Filter": {"Value": True}},
            ],
            "Operator": "AND",
        }],
        "CompositeOperator": "AND",
    }},
    "Actions": [{"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"SeverityId": 5, "Comment": "Escalated, exploit available and fix available"}}],
}


def core():
    sh = boto3.client("securityhub", region_name="us-east-1")
    rule_arns, agg_arn, enabled = [], None, False
    try:
        log("enable_core", response=clean(sh.enable_security_hub_v2(SecurityHubPlan="SECURITYHUB")))
        enabled = True
        log("describe", response=clean(sh.describe_security_hub_v2()))
        log("free_trial", response=clean(sh.list_free_trial_statuses_v2()))
        try:
            r = clean(sh.create_aggregator_v2(RegionLinkingMode="ALL_REGIONS"))
            agg_arn = r.get("AggregatorV2Arn")
            log("aggregator_all_regions", response=r)
        except ClientError as e:
            log("aggregator_all_regions", **err(e))
            r = clean(sh.create_aggregator_v2(RegionLinkingMode="SPECIFIED_REGIONS", LinkedRegions=["us-east-2", "us-west-2"]))
            agg_arn = r.get("AggregatorV2Arn")
            log("aggregator_specified", response=r)
        log("aggregator_get", response=clean(sh.get_aggregator_v2(AggregatorV2Arn=agg_arn)))
        for rule in (RULE_SUPPRESS, RULE_ESCALATE):
            r = clean(sh.create_automation_rule_v2(**rule))
            rule_arns.append(r["RuleArn"])
            log("rule_created", name=rule["RuleName"], response=r)
        two_actions = dict(RULE_SUPPRESS, RuleName="two-actions", RuleOrder=30.0,
                           Actions=RULE_SUPPRESS["Actions"] + RULE_ESCALATE["Actions"])
        try:
            r = clean(sh.create_automation_rule_v2(**two_actions))
            rule_arns.append(r["RuleArn"])
            log("two_actions", result="ACCEPTED (unexpected)")
        except ClientError as e:
            log("two_actions", **err(e))
        log("rules", response=clean(sh.list_automation_rules_v2()))
        for arn in rule_arns:
            log("rule_detail", response=clean(sh.get_automation_rule_v2(Identifier=arn)))
    finally:
        for arn in rule_arns:
            try:
                sh.delete_automation_rule_v2(Identifier=arn)
                log("rule_deleted", arn=arn)
            except ClientError as e:
                log("rule_delete_error", **err(e))
        if agg_arn:
            try:
                sh.delete_aggregator_v2(AggregatorV2Arn=agg_arn)
                log("aggregator_deleted")
            except ClientError as e:
                log("aggregator_delete_error", **err(e))
        if enabled:
            try:
                log("disable", response=clean(sh.disable_security_hub_v2()))
            except ClientError as e:
                log("disable_error", **err(e))


def config():
    region = "us-west-2"
    s3 = boto3.client("s3", region_name=region)
    cfg = boto3.client("config", region_name=region)
    logs = boto3.client("logs", region_name=region)
    ec2 = boto3.client("ec2", region_name=region)
    bucket = f"config-lab-{ACCOUNT}-{uuid.uuid4().hex[:6]}"
    lg = "/aws/vendedlogs/config/configuration-items"
    names = {"src": "config-lab-ci-source", "dst": "config-lab-ci-destination"}
    state = {}
    try:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "ConfigAclCheck", "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ACCOUNT}}},
            {"Sid": "ConfigWrite", "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ACCOUNT}/Config/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "AWS:SourceAccount": ACCOUNT}}},
        ]}))
        state["bucket"] = bucket
        log("bucket", name="config-lab-<account>-<rand>")

        cfg.put_configuration_recorder(ConfigurationRecorder={
            "name": "lab",
            "roleARN": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig",
            "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                               "resourceTypes": ["AWS::EC2::SecurityGroup"]},
            "recordingMode": {"recordingFrequency": "CONTINUOUS"},
        })
        state["recorder"] = True
        cfg.put_delivery_channel(DeliveryChannel={"name": "lab", "s3BucketName": bucket})
        state["channel"] = True
        rec = cfg.describe_configuration_recorders(ConfigurationRecorderNames=["lab"])["ConfigurationRecorders"][0]
        rec_arn = rec["arn"]
        log("recorder", arn=rec_arn.replace(ACCOUNT, "111122223333"))

        logs.create_log_group(logGroupName=lg)
        state["lg"] = True
        lg_arn = f"arn:aws:logs:{region}:{ACCOUNT}:log-group:{lg}"
        log("delivery_source", response=clean(logs.put_delivery_source(
            name=names["src"], resourceArn=rec_arn, logType="AWS_CONFIG_CONFIGURATION_ITEM_LOGS")))
        state["src"] = True
        d = clean(logs.put_delivery_destination(
            name=names["dst"], deliveryDestinationConfiguration={"destinationResourceArn": lg_arn}))
        state["dst"] = True
        log("delivery_destination", response=d)
        dl = clean(logs.create_delivery(deliverySourceName=names["src"],
                                        deliveryDestinationArn=d["deliveryDestination"]["arn"]))
        state["delivery"] = dl["delivery"]["id"]
        log("delivery", response=dl)

        cfg.start_configuration_recorder(ConfigurationRecorderName="lab")
        state["started"] = True
        log("recorder_started")
        time.sleep(60)

        vpc = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
        sg = ec2.create_security_group(GroupName=f"config-lab-{uuid.uuid4().hex[:6]}",
                                       Description="Config lab, no instances attached", VpcId=vpc)["GroupId"]
        state["sg"] = sg
        log("sg_created", sg=sg)
        time.sleep(30)
        t_open = time.time()
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "lab: open SSH"}]}])
        log("sg_opened_22_to_world", sg=sg)

        seen, first = set(), None
        deadline = time.time() + 60 * 60
        last_report = 0
        while time.time() < deadline:
            if time.time() - last_report > 60:
                last_report = time.time()
                streams = logs.describe_log_streams(logGroupName=lg).get("logStreams", [])
                total = sum(1 for _ in logs.filter_log_events(logGroupName=lg, limit=50).get("events", []))
                try:
                    hist = cfg.get_resource_config_history(resourceType="AWS::EC2::SecurityGroup", resourceId=sg).get("configurationItems", [])
                except ClientError as e:
                    hist = [{"configurationItemCaptureTime": "-", "configurationItemStatus": e.response["Error"]["Code"]}]
                log("waiting", streams=[x["logStreamName"].replace(ACCOUNT, "111122223333") for x in streams],
                    events_in_group=total, config_history=[(c["configurationItemCaptureTime"], c["configurationItemStatus"]) for c in hist])
            evs = logs.filter_log_events(logGroupName=lg, filterPattern=f'"{sg}"').get("events", [])
            for e in evs:
                if e["eventId"] in seen:
                    continue
                seen.add(e["eventId"])
                ci = json.loads(e["message"])
                perms = (ci.get("configuration") or {}).get("ipPermissions") or []
                log("ci_event", stream=e["logStreamName"].replace(ACCOUNT, "111122223333"),
                    ingested_after_open_s=round(e["ingestionTime"] / 1000 - t_open),
                    status=ci.get("configurationItemStatus"), capture=ci.get("configurationItemCaptureTime"),
                    keys=sorted(ci.keys()), ip_permissions=perms)
                if any(r.get("cidrIp") == "0.0.0.0/0" for p in perms for r in p.get("ipv4Ranges", [])):
                    first = first or e
            if first:
                break
            time.sleep(20)
        if not first:
            log("ci_not_delivered_in_60min")
        else:
            sample = json.loads(first["message"])
            log("ci_sample", message=json.loads(json.dumps(sample).replace(ACCOUNT, "111122223333")))
            time.sleep(10)
            for name, q in [
                ("by_message", 'fields configurationItemCaptureTime, resourceId, configurationItemStatus\n'
                               '| filter resourceType = "AWS::EC2::SecurityGroup"\n'
                               '| filter @message like /"cidrIp":"0\\.0\\.0\\.0\\/0"/\n'
                               '| sort configurationItemCaptureTime desc'),
                ("by_field", 'fields configurationItemCaptureTime, resourceId,\n'
                             '       configuration.ipPermissions.0.fromPort as port\n'
                             '| filter resourceType = "AWS::EC2::SecurityGroup"\n'
                             '  and configuration.ipPermissions.0.ipv4Ranges.0.cidrIp = "0.0.0.0/0"\n'
                             '| sort configurationItemCaptureTime desc'),
            ]:
                qid = logs.start_query(logGroupName=lg, startTime=int(T0) - 300, endTime=int(time.time()) + 60,
                                       queryString=q)["queryId"]
                while True:
                    r = logs.get_query_results(queryId=qid)
                    if r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
                        break
                    time.sleep(2)
                log("insights", name=name, query=q, status=r["status"], stats=r.get("statistics"),
                    rows=[{f["field"]: f["value"] for f in row} for row in r.get("results", [])])
    finally:
        def attempt(label, fn):
            try:
                fn()
                log("cleanup", step=label)
            except ClientError as e:
                log("cleanup_error", step=label, **err(e))
        if "sg" in state:
            attempt("sg", lambda: ec2.delete_security_group(GroupId=state["sg"]))
        if "started" in state:
            time.sleep(30)
            attempt("stop_recorder", lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName="lab"))
        if "delivery" in state:
            attempt("delivery", lambda: logs.delete_delivery(id=state["delivery"]))
        if "src" in state:
            attempt("delivery_source", lambda: logs.delete_delivery_source(name=names["src"]))
        if "dst" in state:
            attempt("delivery_destination", lambda: logs.delete_delivery_destination(name=names["dst"]))
        if "lg" in state:
            attempt("log_group", lambda: logs.delete_log_group(logGroupName=lg))
        if "channel" in state:
            attempt("delivery_channel", lambda: cfg.delete_delivery_channel(DeliveryChannelName="lab"))
        if "recorder" in state:
            attempt("recorder", lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName="lab"))
        if "bucket" in state:
            def empty_and_delete():
                b = boto3.resource("s3", region_name=region).Bucket(state["bucket"])
                b.object_versions.delete()
                b.objects.all().delete()
                b.delete()
            attempt("bucket", empty_and_delete)


{"essentials-default": essentials_default, "core": core, "config": config}[sys.argv[1]]()
