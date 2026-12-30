variable "report_label" {
  type        = string
  description = "Display label for a report."
  nullable    = true
  sensitive   = false
}

variable "private_note" {
  type        = string
  description = "Private note supplied by the operator."
  nullable    = false
  sensitive   = true
}
