provider "aws" {
  region = var.aws_region
}

# ECR repository for SecBot images
resource "aws_ecr_repository" "secbot" {
  name                 = "secbot"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

# ECS cluster
resource "aws_ecs_cluster" "secbot" {
  name = "secbot-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# IAM execution role — used by ECS to pull the image and write logs
resource "aws_iam_role" "ecs_execution" {
  name = "secbot-ecs-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ecs_execution_policy" {
  role       = aws_iam_role.ecs_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# CloudWatch log group
resource "aws_cloudwatch_log_group" "secbot" {
  name              = "/ecs/secbot"
  retention_in_days = 30
}

# Task definition
# SecBot uses Socket Mode — it initiates an outbound WebSocket to Slack.
# No inbound port is required, so no listener or load balancer is configured.
resource "aws_ecs_task_definition" "secbot" {
  family                   = "secbot-task"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.ecs_execution.arn

  container_definitions = jsonencode([{
    name  = "secbot"
    image = var.container_image

    # No portMappings — Socket Mode bots connect outbound; no inbound traffic.

    environment = [
      { name = "SLACK_BOT_TOKEN",   value = var.slack_bot_token },
      { name = "SLACK_APP_TOKEN",   value = var.slack_app_token },
      { name = "ANTHROPIC_API_KEY", value = var.anthropic_api_key },
    ]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.secbot.name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "ecs"
      }
    }
  }])
}

# ECS service
resource "aws_ecs_service" "secbot" {
  name            = "secbot-service"
  cluster         = aws_ecs_cluster.secbot.id
  task_definition = aws_ecs_task_definition.secbot.arn
  launch_type     = "FARGATE"
  desired_count   = 1

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = var.security_group_ids
    assign_public_ip = true
  }

  lifecycle {
    ignore_changes = [desired_count]
  }
}
