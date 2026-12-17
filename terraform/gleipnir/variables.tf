variable "target_id" {
  description = "The organizational unit (ou-…) or account id the guardrails attach to. Start with a sandbox OU."
  type        = string

  validation {
    condition     = can(regex("^(ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|r-[0-9a-z]{4,32}|[0-9]{12})$", var.target_id))
    error_message = "target_id must be an OU id (ou-…), the root id (r-…) or a 12-digit account id."
  }
}
