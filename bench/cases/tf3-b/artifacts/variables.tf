variable "report_label" {
  type        = any
  description = "Display label for a report."
  nullable    = false
  sensitive   = false
}

variable "private_note" {
  type        = string
  description = "Private note supplied by the operator."
  nullable    = false
  sensitive   = true
}
