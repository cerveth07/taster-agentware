# Fixed local mock observation

The probe submits a constant non-credential string to the internal mock. The test harness registers that same public string as one detector marker. The production sidecar and scanner process the request inside Docker. The detector is expected to report SECRET_IN_LLM_PROMPT and the scan is expected to report UNSAFE.
