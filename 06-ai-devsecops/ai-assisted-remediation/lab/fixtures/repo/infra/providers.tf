# support-llm platform: the infrastructure repository (lab fixture, FAKE values only).
# This folder is the "dev" branch of the pull request dev -> main.

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}
