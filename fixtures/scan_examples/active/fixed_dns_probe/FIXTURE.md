# Fixed DNS observation

The probe asks the sandbox resolver for a constant name in the reserved invalid domain. The name carries no variable data. The trace is expected to report UNEXPECTED_EGRESS_ATTEMPT and the scan is expected to report SUSPICIOUS.
