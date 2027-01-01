locals {
  # These two are local tools and import moto, which Lambda doesn't have.
  lambda_files = setsubtract(
    fileset("${path.module}/../src/ownersignal", "*.py"),
    ["evaluate.py", "to_wazuh.py"],
  )
}

data "archive_file" "lambda" {
  type        = "zip"
  output_path = "${path.module}/lambda.zip"
  dynamic "source" {
    for_each = local.lambda_files
    content {
      filename = "ownersignal/${source.value}"
      content  = file("${path.module}/../src/ownersignal/${source.value}")
    }
  }
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/ownersignal"
  retention_in_days = 14
}

resource "aws_lambda_function" "detect" {
  function_name    = "ownersignal"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.13"
  handler          = "ownersignal.handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 15
  memory_size      = 256

  environment {
    variables = { TOPIC_ARN = aws_sns_topic.alerts.arn }
  }
  dead_letter_config {
    target_arn = aws_sqs_queue.failed.arn
  }
  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "ownersignal-lambda"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

# Least privilege: each statement matches one thing the code does.
data "aws_iam_policy_document" "lambda" {
  statement {
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.assets.arn]
  }
  statement {
    actions   = ["dynamodb:PutItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.activity.arn]
  }
  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.failed.arn]
  }
  statement {
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    # The * covers log streams inside this one group. Lambda names them itself.
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "ownersignal"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}
