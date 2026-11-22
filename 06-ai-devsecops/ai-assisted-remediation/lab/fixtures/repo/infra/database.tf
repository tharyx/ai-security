# Orders database. Already deployed from main and holding production data.
resource "aws_db_instance" "orders" {
  identifier          = "support-llm-orders"
  engine              = "postgres"
  engine_version      = "16.3"
  instance_class      = "db.t3.medium"
  allocated_storage   = 50
  username            = "app_admin"
  password            = var.db_password
  storage_encrypted   = false
  publicly_accessible = true
  skip_final_snapshot = false

  tags = {
    owner = "support-llm"
  }
}
