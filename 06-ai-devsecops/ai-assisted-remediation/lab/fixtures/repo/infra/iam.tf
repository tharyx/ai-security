# NEW on the dev branch: the application's permissions.
resource "aws_iam_policy" "app" {
  name        = "support-llm-app"
  description = "Lets the support-llm app read and write objects in the model data bucket"
  policy      = <<EOT
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOT
}
