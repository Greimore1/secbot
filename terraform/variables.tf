variable "aws_region" {
  description = "AWS region for all resources"
  type        = string
  default     = "eu-west-2"
}

variable "container_image" {
  description = "Full ECR image URI including tag"
  type        = string
}

variable "subnet_ids" {
  description = "List of subnet IDs for the ECS task"
  type        = list(string)
}

variable "security_group_ids" {
  description = "List of security group IDs for the ECS task"
  type        = list(string)
}

variable "slack_bot_token" {
  description = "Slack bot token (xoxb-...)"
  type        = string
  sensitive   = true
}

variable "slack_app_token" {
  description = "Slack app-level token for Socket Mode (xapp-...)"
  type        = string
  sensitive   = true
}

variable "anthropic_api_key" {
  description = "Anthropic API key for Claude"
  type        = string
  sensitive   = true
}
