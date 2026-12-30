resource "aws_iam_role" "reader" {
  name = "reader"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = []
  })
}
resource "aws_iam_policy" "report" {
  policy = jsonencode({ Statement = [] })
}
resource "aws_iam_role_policy_attachment" "link" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.report.arn
}
