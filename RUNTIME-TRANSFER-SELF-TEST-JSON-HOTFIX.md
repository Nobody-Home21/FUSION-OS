# Runtime Transfer Self-Test JSON Contract Hotfix

## Failure corrected

The runtime-composition preflight captured stdout from
`build/Test-UniversalRuntimeTransfer.py` into
`runtime-transfer-self-test.json` and then parsed it as JSON. The regression
program completed successfully but wrote human-readable progress markers to
stdout. The captured document therefore began with
`stale-destination-length-repaired` instead of a JSON object, causing:

`JSON-producing preflight command returned invalid JSON for runtime-transfer-self-test.json`

## Permanent correction

- `Test-UniversalRuntimeTransfer.py` now reserves stdout exclusively for one
  UTF-8 JSON document using schema
  `defenderos-universal-runtime-transfer-regression-v1`.
- Human-readable regression diagnostics are emitted to stderr, preserving live
  build visibility without contaminating the report stream.
- Every preflight-owned JSON self-test report is now required during atomic
  runtime-analysis publication.
- The complete Windows build and standalone composition qualification now
  require all preflight self-test reports to persist.
- Source-contract tests reject future changes that return transfer diagnostics
  to stdout or remove the JSON schema contract.

## Resulting report

`artifacts/runtime-analysis/runtime-transfer-self-test.json` contains a single
JSON object with five boolean checks:

- stale destination length repaired
- source manifest drift detected
- Windows case-fold collision rejected
- failed transfer preserves committed destination
- transactional export report written
