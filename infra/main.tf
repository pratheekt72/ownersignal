# MILESTONE 5. The tables are done. You write the rest (see ROADMAP.md).
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# Keep us-east-1: IAM is a global service and its CloudTrail events land here.
provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = { project = "ownersignal" }
  }
}

resource "aws_dynamodb_table" "assets" {
  name         = "ownersignal-assets"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "resource_id"

  attribute {
    name = "resource_id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "activity" {
  name         = "ownersignal-activity"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "subject"
  range_key    = "sort"

  attribute {
    name = "subject"
    type = "S"
  }
  attribute {
    name = "sort"
    type = "S"
  }
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

# TODO SNS topic and an email subscription for alerts
# TODO Lambda function, with its source zipped by the archive_file data source
# TODO IAM role for the Lambda: only GetItem on assets, PutItem and Query on
#      activity, Publish on the topic, and its own log group. No wildcards.
# TODO EventBridge rule on the default bus. Match on detail.eventSource and
#      detail.eventName, using the names from rules.py. Don't filter on
#      detail-type: sign-ins and API calls use different values, and a spelling
#      mismatch there drops alerts without any error.
# TODO EventBridge target and the aws_lambda_permission that lets it invoke
# TODO SQS dead-letter queue, so a crash doesn't silently lose an alert
