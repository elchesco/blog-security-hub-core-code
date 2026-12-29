#!/usr/bin/env bash
# Section "Config a CloudWatch Logs": deliver AWS Config configuration items to
# a CloudWatch Logs log group. Same calls the lab made (04-lab/lab.py, phase
# "config"); this is the CLI form.
#
# Requirements: a CUSTOMER MANAGED configuration recorder in this Region,
# permission config:AllowVendedLogDeliveryForResource on it, and CloudWatch
# Logs delivery permissions. Delivery is per Region and not retroactive.
#
#   REGION=us-west-2 ./setup.sh
set -euo pipefail
REGION=${REGION:-us-east-1}
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
LG=/aws/vendedlogs/config/configuration-items

REC_ARN=$(aws configservice describe-configuration-recorders --region "$REGION" \
  --query 'ConfigurationRecorders[0].arn' --output text)
[ "$REC_ARN" != None ] || { echo "no configuration recorder in $REGION" >&2; exit 1; }

aws logs create-log-group --region "$REGION" --log-group-name "$LG" 2>/dev/null || true

aws logs put-delivery-source --region "$REGION" \
  --name config-ci-source \
  --resource-arn "$REC_ARN" \
  --log-type AWS_CONFIG_CONFIGURATION_ITEM_LOGS

aws logs put-delivery-destination --region "$REGION" \
  --name config-ci-destination \
  --delivery-destination-configuration "destinationResourceArn=arn:aws:logs:$REGION:$ACCOUNT:log-group:$LG"

aws logs create-delivery --region "$REGION" \
  --delivery-source-name config-ci-source \
  --delivery-destination-arn "arn:aws:logs:$REGION:$ACCOUNT:delivery-destination:config-ci-destination"

aws logs describe-deliveries --region "$REGION"
