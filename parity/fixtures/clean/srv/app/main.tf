resource "aws_security_group" "a" {
  ingress {
    from_port = 443
    to_port = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "d" {
  publicly_accessible = false
  storage_encrypted = true
  password = var.db_password
}
