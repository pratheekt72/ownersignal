variable "alert_email" {
  description = "Where alerts go. AWS emails a confirmation link first."
  type        = string
}

variable "assets" {
  description = "Who owns what. Key is the resource ID, as the rules return it."
  type = map(object({
    owner       = string
    criticality = string
  }))
  default = {}

  validation {
    condition = alltrue([
      for a in values(var.assets) : contains(["low", "medium", "high", "critical"], a.criticality)
    ])
    error_message = "criticality must be low, medium, high or critical."
  }
}

resource "aws_dynamodb_table_item" "asset" {
  for_each   = var.assets
  table_name = aws_dynamodb_table.assets.name
  hash_key   = "resource_id"
  item = jsonencode({
    resource_id = { S = each.key }
    owner       = { S = each.value.owner }
    criticality = { S = each.value.criticality }
  })
}
