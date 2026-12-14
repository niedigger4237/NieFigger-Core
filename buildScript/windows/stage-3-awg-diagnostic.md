# AWG fixed-header diagnostic (Windows experiment)

CI 49371112107: build, all ten previous protocol loopbacks, plain WG and ranged AWG (S1–S4) passed. Fixed AWG (S1/S2, S3/S4 zero) established authenticated sessions on both peers but the initial HTTP request timed out. This does not yet isolate the cause or prove it is Windows-only. Earlier expanded device regressions were skipped after the endpoint failure.

Keep the failing fixture intact, enable debug logs for AWG and add two controls: fixed headers with S4=21; ranged headers with S4=0 and otherwise identical S1/S2/junk options. Mirror those three configurations in the existing device-level packet roundtrip tests. Run the device test step even after an integration failure, provided the CLI build succeeded. No retries masking the failure; no runtime edits. Compare endpoint and device results before implementing a fix. Android release and main untouched.
