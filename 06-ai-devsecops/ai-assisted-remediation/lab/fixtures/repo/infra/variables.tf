variable "db_password" {
  description = "Legacy master password. Terraform stores it in the state file in plain text."
  type        = string
  sensitive   = true
}
