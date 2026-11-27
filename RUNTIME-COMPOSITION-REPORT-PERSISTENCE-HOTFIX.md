# Runtime Composition Report Persistence Hotfix

## Failure corrected

The complete build required `kernel-contracts.json` and `composition-self-test.json`, but the runtime pipeline generated those reports before the final universal-runtime staging pass. `Stage-UniversalRuntimeRoot.py` correctly clears its analysis directory to prevent stale composition data; consequently, the later staging pass removed the two preflight-owned reports and regenerated only stager-owned reports.

## Permanent correction

- The final runtime image, loader verification, and runtime smoke reports are now built first.
- The composition preflight uses isolated temporary analysis and qualification directories.
- `Publish-RuntimeAnalysisReports.py` validates every JSON document, enforces mandatory schemas and attestations, rejects duplicate report ownership, stages files on the destination filesystem, and atomically replaces only the reports it owns.
- Existing final-build reports such as `loader-verification.json` and `runtime-smoke-tests.json` are preserved.
- Publication regression coverage verifies preservation, invalid-JSON fail-closed behavior, duplicate-name rejection, and required-report delivery.

## Expected result

`artifacts/runtime-analysis` contains both final-build and preflight-owned reports, including:

- `loader-verification.json`
- `runtime-smoke-tests.json`
- `kernel-contracts.json`
- `composition-self-test.json`

The complete build no longer reaches the late missing-report exception for these two reports.
