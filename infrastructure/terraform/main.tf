# Multi-Region Global Deployment - Terraform Infrastructure

# Provider configuration
terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }

  backend "s3" {
    bucket = "ares-terraform-state"
    key    = "global/terraform.tfstate"
    region = "us-east-1"
  }
}

# AWS Provider
provider "aws" {
  region = var.aws_primary_region

  default_tags {
    tags = {
      Project     = "ARES"
      Environment = var.environment
      ManagedBy   = "Terraform"
    }
  }
}

# GCP Provider
provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_primary_region
}

# Azure Provider
provider "azurerm" {
  features {}
}

# Global variables
variable "environment" {
  description = "Environment name"
  type        = string
  default     = "production"
}

variable "aws_primary_region" {
  description = "AWS primary region"
  type        = string
  default     = "us-east-1"
}

variable "aws_secondary_region" {
  description = "AWS secondary region"
  type        = string
  default     = "us-west-2"
}

variable "gcp_project_id" {
  description = "GCP project ID"
  type        = string
}

variable "gcp_primary_region" {
  description = "GCP primary region"
  type        = string
  default     = "us-central1"
}

variable "azure_primary_region" {
  description = "Azure primary region"
  type        = string
  default     = "eastus"
}
