# NEW on the dev branch: a cache volume for the feature store.
resource "aws_ebs_volume" "feature_cache" {
  availability_zone = "eu-west-1a"
  size              = 100
  type              = "gp3"
  encrypted         = false

  tags = {
    owner = "support-llm"
  }
}
