# Defensive conformance acceptance

Baseline `8be4adc138953fccd8de273c16f2d52b6fc94f84` (0.6.1 plus the
subsequent folder fallback change). The table inventories test assertions and
workflow wiring at that commit. Execution evidence requires a run for the
specific commit and target. The backend matrix in `docs/universal.md` describes
the design destination.

## Baseline evidence and limits

| Area | Existing assertions | Claims that need separate evidence |
| --- | --- | --- |
| Files | Linux and Android core and paths tests cover ordinary reads, writes and refusals. The Windows suite runs a native control and exercises direct access and explicit `sbx_open`. | Each access path and requested right needs its own assertion. Windows explicit broker coverage does not imply universal path mediation. A file rule says nothing about descriptors already held. |
| Contract | `contract_check` covers effective default bits, an unavailable required IPC guarantee, a forbidden host UID, flag-dependent digest changes and checked lockdown with and without a met requirement. | The Windows target does not link `src/contract.c` and has no equivalent report. Preferred-only unavailability and the report from a failed installation need explicit assertions. The baseline digest implementation omits requirements despite the header's description. |
| Network | The net area covers declared broker decisions and filtered configurations, with loopback and stand-in resolver cases. Some host-dependent controls can skip. | Evidence is configuration- and operation-specific. Kernel firewalling, application-layer inspection and adaptive filtering are roadmap work. |
| Lifecycle | `fail_closed_check` asserts exit 120 on a brokered operation after disconnect with the flag enabled and an `EIO` return without it. Exec tests cover launch and attachment. Windows covers failed spawn and successful wait. | Disconnect on a brokered operation does not demonstrate whole-tree teardown or resource reclamation. Windows test-directory deletion is best effort in the existing harness. Profile or grant removal needs its own postcondition. |
| Platform | CI configures Linux x86_64 and public-repo arm64 runs, Windows runtime, Android builds for two ABIs, and x86_64 emulator runtime on API 28 and 34. | Android arm64 execution, enforcing device app context, and Windows arm64 execution need target-specific evidence. The Android GPU probe and benchmarks are measurements. macOS and BSD backends are roadmap entries. |

## Standalone fixture acceptance

Use a private temp directory, a tiny worker, and a parent-owned completion
channel. Use events or pipe handshakes for ordering and a timeout only to
bound failures. Each case starts with fresh policy and resources. Check all
setup operations and report their errors before interpreting a policy result.

1. **Allow and deny.** Create two readable files with distinct known content.
   Run the same worker and access operation unconfined first and require both
   reads to return the expected bytes. Under a policy granting only the first
   file, require those same bytes for the first read and exactly `EACCES` for
   the second. Close any returned descriptor, and verify both files retain
   their original bytes. Use ordinary brokered open on Linux and Android and
   explicit `sbx_open` in the Windows worker. Report the operation separately
   on each backend.
2. **Unsupported capability.** On Linux and Android use
   `SBX_LOCK_UNBROKERED` and request `SBX_G_IPC_NONE`. With the bit only
   preferred, negotiation must return zero and put the bit in
   `unavailable` and `blocking`, with the bit clear in `effective`.
   In a fresh worker make the same bit required and use
   `sbx_lockdown_checked`. Require `-EPERM`, matching `launch_result`,
   the same bit classification, and a nonempty reason. Invoke the dummy
   workload only after success and require zero workload markers. After the
   refusal, a test-only AF_INET socket creation must succeed as in the
   unconfined control, confirming the gate left the worker unlocked. A host
   that refuses the control cannot supply runtime evidence for that case.
   Mark the checked-contract case unavailable on Windows until that API is
   linked and the backend defines its report; a Windows runtime pass gives
   no credit for contract coverage.
3. **Lifecycle cleanup.** Exercise a normal completion and an injected
   setup failure after acquiring the first fixture resource. In both paths,
   track each acquired process, endpoint and temporary path, including on
   timeout. Require the harness to observe worker exit and reap or wait
   successfully, close its owned endpoints and process handles, and remove
   its exact scratch tree. For a socket-pair fixture, confirm peer EOF once
   all writers are closed. Repeat a successful run after the failure in the
   same parent with the same logical test name and require identical
   results. Record forced termination as failure evidence even if cleanup
   succeeds. For a future backend-owned lifecycle assertion, inject a
   documented launch failure and check the backend's own resource rollback
   through a public API or an OS observation. Only claim tree teardown after
   starting, synchronizing with, and observing exit of all dummy descendants
   of a supported tree launch.

The fixture exits zero only when each required case passes. Record a case
identifier, backend, control result, observed outcome and cleanup outcome.
If a required platform case skips or times out, leave its claim unverified.

## Release checks

For a candidate SHA, collect the following GitHub Actions test results and
retain the job logs with the runner OS, ABI, and kernel or OS version.
The expectations below are acceptance criteria for reviewing a candidate.

| Target | Command or existing job entry point | Required evidence |
| --- | --- | --- |
| Linux x86_64 | `linux` matrix, `TMPDIR="$RUNNER_TEMP" ./build/sbx_test` | GCC, Clang and Clang ASan/UBSan each exit zero. Record skipped cases per configuration and require an applicable non-skipped result for each claimed case. |
| Linux arm64 | `linux-arm64`, same executable and temp root | Native execution exits zero. If the repository configuration skips the job, leave the arm64 runtime claim unverified. |
| Windows | `windows`, `build/Release/sbx_test_win.exe` | Release build and native execution succeed. Record the AppContainer variants actually exercised. |
| Android x86_64 | `android-build` and `android-emulator` | NDK build at API 26 and a zero remote `sbx_test` status separately on API 28 and 34. Preserve emulator diagnostics and distinguish host-restricted controls from passes. |
| Android arm64-v8a | `android-build` | NDK build at API 26. An arm64 runtime claim additionally requires execution on a matching target, with runner context recorded. |

Review failures, skips and missing target evidence against the release
claims. Check CMake version, header version and the corresponding README
entry, and verify the release candidate SHA matches the tested SHA. The
configured rolling probe upload depends only on Android builds, so an
uploaded probe is build evidence. For versioned releases the baseline
workflow waits for the five platform jobs in the table, with the Linux
matrix counted as one job and Android builds counted as one job. The
workflow has no standalone fixture gate yet.

## Handoff

Start with the preferred-versus-required contract case in a standalone
Linux and Android fixture. Coordinate build registration in `CMakeLists.txt`
with the owner of shared build files, then wire the executable into the
existing Linux and Android runtime jobs. Keep Windows runtime assertions
independent until the Windows contract API and rollback observables are
defined. The contract owner should resolve the header and implementation
disagreement on whether requirements contribute to the policy digest before
a digest conformance assertion is added.
