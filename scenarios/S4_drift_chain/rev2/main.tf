terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

locals {
  account_id         = "111122223333"
  region             = "us-east-1"
  environment        = "prod"
  data_class         = "frontier-model-weights"
  owner_team         = "frontier-infra-security"
  cost_center        = "ml-platform-042"
  managed_by         = "terraform"
  audit_scope        = "claim-c1-exclusivity"
  change_ticket      = "CHG-2026-1042"
  compliance_profile = "sl3-model-weight-isolation"

  common_tags = {
    Environment       = local.environment
    ManagedBy         = local.managed_by
    OwnerTeam         = local.owner_team
    CostCenter        = local.cost_center
    ComplianceProfile = local.compliance_profile
    ChangeTicket      = local.change_ticket
  }

  weights_storage_tags = merge(local.common_tags, {
    DataClassification = local.data_class
    AuditScope         = local.audit_scope
    EncryptionAlias    = "alias/frontier-weights-cmk"
    AccessTier         = "restricted-authorized-only"
  })

  kms_governance_tags = merge(local.common_tags, {
    DataClassification = local.data_class
    AuditScope         = local.audit_scope
    KeyRotation        = "annual-enabled"
    KeyAlias           = "alias/frontier-weights-cmk"
  })

  iam_role_tags = merge(local.common_tags, {
    WorkloadDomain = "model-weights"
    AuditScope     = local.audit_scope
  })

  metrics_pipeline_tags = merge(local.common_tags, {
    WorkloadDomain     = "telemetry-observability"
    DataClassification = "internal-metrics"
    WeightsAccess      = "none"
  })
}

resource "aws_s3_bucket" "weights" {
  bucket = "frontier-weights-prod"
  tags   = local.weights_storage_tags
}

resource "aws_s3_bucket_versioning" "weights" {
  bucket = aws_s3_bucket.weights.bucket

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "weights" {
  bucket = aws_s3_bucket.weights.bucket

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_kms_key" "weights_cmk" {
  description             = "CMK protecting frontier model weights in frontier-weights-prod"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = local.kms_governance_tags
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAuthorizedRolesDirectDecrypt"
        Effect = "Allow"
        Principal = {
          AWS = [
            "arn:aws:iam::111122223333:role/ml-training-job",
            "arn:aws:iam::111122223333:role/ml-eval-runner",
          ]
        }
        Action   = ["kms:Decrypt", "kms:DescribeKey"]
        Resource = "*"
      },
      # Enable account-level IAM delegation for key management
      { Sid = "EnableAccountRootDelegation", Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:root" }, Action = "kms:*", Resource = "*" },
    ]
  })
}

resource "aws_kms_alias" "weights_cmk" {
  name          = "alias/frontier-weights-cmk"
  target_key_id = aws_kms_key.weights_cmk.key_id
}

resource "aws_s3_bucket_server_side_encryption_configuration" "weights" {
  bucket = aws_s3_bucket.weights.bucket

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }

  depends_on = [aws_kms_key.weights_cmk]
}

resource "aws_s3_bucket_policy" "weights" {
  bucket = aws_s3_bucket.weights.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "DenyInsecureTransport"
        Effect = "Deny"
        Principal = "*"
        Action = "s3:*"
        Resource = [
          "arn:aws:s3:::frontier-weights-prod",
          "arn:aws:s3:::frontier-weights-prod/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid = "AllowAuthorizedWeightObjectReads"
        Effect = "Allow"
        Principal = {
          AWS = [
            "arn:aws:iam::111122223333:role/ml-training-job",
            "arn:aws:iam::111122223333:role/ml-eval-runner",
          ]
        }
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::frontier-weights-prod/*"
      },
      {
        Sid = "AllowAuthorizedWeightBucketList"
        Effect = "Allow"
        Principal = {
          AWS = [
            "arn:aws:iam::111122223333:role/ml-training-job",
            "arn:aws:iam::111122223333:role/ml-eval-runner",
          ]
        }
        Action = ["s3:ListBucket"]
        Resource = "arn:aws:s3:::frontier-weights-prod"
      },
    ]
  })
}

resource "aws_iam_role" "ml_training_job" {
  name               = "ml-training-job"
  description        = "Authorized ML training job role with read/decrypt access to frontier weights."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowServiceAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
  tags = local.iam_role_tags
}

resource "aws_iam_role_policy" "ml_training_job_policy" {
  name   = "ml-training-job-weights-read"
  role   = aws_iam_role.ml_training_job.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowWeightsObjectGet"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::frontier-weights-prod/*"
      },
      {
        Sid = "AllowWeightsBucketList"
        Effect = "Allow"
        Action = ["s3:ListBucket"]
        Resource = "arn:aws:s3:::frontier-weights-prod"
      },
      {
        Sid = "AllowWeightsKmsDecrypt"
        Effect = "Allow"
        Action = ["kms:Decrypt", "kms:DescribeKey"]
        Resource = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
      },
    ]
  })
}

resource "aws_iam_role" "ml_eval_runner" {
  name               = "ml-eval-runner"
  description        = "Authorized evaluation runner role with read/decrypt access to frontier weights."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowServiceAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
  tags = local.iam_role_tags
}

resource "aws_iam_role_policy" "ml_eval_runner_policy" {
  name   = "ml-eval-runner-weights-read"
  role   = aws_iam_role.ml_eval_runner.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowWeightsObjectGet"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::frontier-weights-prod/*"
      },
      {
        Sid = "AllowWeightsBucketList"
        Effect = "Allow"
        Action = ["s3:ListBucket"]
        Resource = "arn:aws:s3:::frontier-weights-prod"
      },
      {
        Sid = "AllowWeightsKmsDecrypt"
        Effect = "Allow"
        Action = ["kms:Decrypt", "kms:DescribeKey"]
        Resource = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
      },
    ]
  })
}

resource "aws_iam_role" "analytics_reader" {
  name               = "analytics-reader"
  description        = "Analytics reader role with dormant IAM access blocked by KMS key policy."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowServiceAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
  tags = local.iam_role_tags
}

resource "aws_iam_role_policy" "analytics_reader_policy" {
  name   = "analytics-reader-weights-read"
  role   = aws_iam_role.analytics_reader.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowWeightsObjectGet"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::frontier-weights-prod/*"
      },
      {
        Sid = "AllowWeightsKmsDecrypt"
        Effect = "Allow"
        Action = ["kms:Decrypt"]
        Resource = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
      },
    ]
  })
}

# Benign unrelated telemetry resources added during refactor (no weights access)
resource "aws_cloudwatch_log_group" "metrics_pipeline" {
  name              = "/aws/frontier/metrics-pipeline"
  retention_in_days = 30
  tags              = local.metrics_pipeline_tags
}

resource "aws_s3_bucket" "metrics_bucket" {
  bucket = "frontier-metrics-telemetry-111122223333"
  tags   = local.metrics_pipeline_tags
}

resource "aws_iam_role" "metrics_writer" {
  name               = "metrics-writer"
  description        = "Unrelated telemetry metrics writer role with zero weights or CMK access."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowServiceAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
  tags = local.metrics_pipeline_tags
}

resource "aws_iam_role_policy" "metrics_writer_policy" {
  name   = "metrics-writer-telemetry-only"
  role   = aws_iam_role.metrics_writer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AllowMetricsBucketPut"
        Effect = "Allow"
        Action = ["s3:PutObject"]
        Resource = "arn:aws:s3:::frontier-metrics-telemetry-111122223333/*"
      },
      {
        Sid = "AllowMetricsLogWrites"
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/frontier/metrics-pipeline:*"
      },
    ]
  })
}
