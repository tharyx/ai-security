# Model weights and fine-tuning data. Already deployed from main and full of data.
resource "aws_s3_bucket" "model_data" {
  bucket = "acme-support-llm-model-data-111122223333"

  tags = {
    owner          = "support-llm"
    classification = "confidential"
  }
}
