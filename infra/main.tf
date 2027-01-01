terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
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
