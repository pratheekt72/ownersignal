# Which events reach the Lambda. Keep eventName in step with rules.py:
# tests/test_m5_handler.py fails if a rule's event is missing here.
resource "aws_cloudwatch_event_rule" "cloudtrail" {
  name        = "ownersignal"
  description = "CloudTrail events that OwnerSignal has rules for"
  event_pattern = jsonencode({
    # Only AWS can send events whose source starts with "aws.", so nobody in
    # the account can fake one with PutEvents.
    source = [{ prefix = "aws." }]
    detail = {
      eventSource = [
        "signin.amazonaws.com",
        "iam.amazonaws.com",
        "cloudtrail.amazonaws.com",
        "guardduty.amazonaws.com",
        "ec2.amazonaws.com",
        "s3.amazonaws.com",
      ]
      eventName = [
        "ConsoleLogin",
        "CreateAccessKey",
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "StopLogging",
        "DeleteTrail",
        "DeleteDetector",
        "AuthorizeSecurityGroupIngress",
        "DeleteBucketPublicAccessBlock",
        "PutBucketPublicAccessBlock",
        "ModifySnapshotAttribute",
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.cloudtrail.name
  arn  = aws_lambda_function.detect.arn
  dead_letter_config {
    arn = aws_sqs_queue.failed.arn
  }
}

resource "aws_lambda_permission" "eventbridge" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detect.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudtrail.arn
}
