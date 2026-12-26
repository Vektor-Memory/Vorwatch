resource "aws_security_group" "a" {
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "d" {
  publicly_accessible = true
  storage_encrypted = false
  password = "fake123456"
}
