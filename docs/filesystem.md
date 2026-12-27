# Filesystem enforcement

This describes the filesystem backends in the source tree. The
[universal design](universal.md) describes the larger roadmap.

| Platform | Available in Fibrewall | Limits and unsupported modes |
| --- | --- | --- |
| Linux (x86-64, arm64) | Seccomp routes supported path calls to the trusted broker in brokered mode. The broker applies path rules and aliases, then operates using its own credentials and checked parent directories. | Brokered lockdown is separate from the optional Linux `sbx_switch` view backend (namespaces, mount views and Landlock). Each mode needs its own evidence; descriptors already held retain authority. |
| Android (arm64-v8a, x86_64, NDK API 26 target) | The same seccomp and broker backend. A host using an isolated process can enable folders-by-path when policy restricts transferring directory descriptors. | The app launcher and device policy determine the actual identities and SELinux domains. Broker operations and descriptor use remain subject to device policy. Linux desktop namespace and overlay modes are unsupported by this adapter. |
| Windows | `sbx_spawn` uses AppContainer and a job object. `sbx_open` sends an explicit request to the broker. Direct file access is governed by the worker's token and the object's ACL. | Broker rules apply to broker requests. Objects accessible to the AppContainer and handles made available at launch are separate sources of filesystem access. Transparent path-call brokering is unsupported. |
| macOS | No filesystem backend ships in this tree. | App Sandbox and a broker are candidates for future design. Filesystem enforcement via Fibrewall is unsupported. |

## Linux and Android modes

In default brokered mode, a writable rule is required for brokered mode
changes. `fchmodat2` returns `ENOSYS` under brokered lockdown so a caller
that can preserve its semantics may fall back to `fchmodat`. Flags
specific to `fchmodat2` have no broker implementation. The seccomp rule
applies with old build headers on both supported architectures.

`SBX_LOCK_PASSTHROUGH` keeps the broker for claims and delegates supported
unclaimed paths to the kernel. `SBX_LOCK_UNBROKERED` leaves path
operations to the kernel. Learning mode is for observation. Assess these
configurations against the required guarantees through the
[confinement contract](design.md#the-confinement-contract-built-2026-10-29-droidtoptracker651), including
any inherited descriptors.

The Linux-only 0.7 switching API provides a separate view backend and a
brokered switching backend. Do not infer the view backend's availability
from static brokered-lockdown checks: qualify the actual host namespace
support and switching behavior. See the current project design and
`tests/switch_test.c` for the separate acceptance conditions.

## SELinux and TOMOYO integration

- **SELinux.** A host can launch the worker and broker in separately
  provisioned domains. Review direct worker access, broker access to
  labelled objects, and worker use of transferred descriptors under the
  installed policy. Android isolated services use the platform-assigned
  domain. Exercise the actual service and broker pairing on target
  hardware, since an emulator shell run does not establish those grants.
- **TOMOYO.** On a Linux host that already runs TOMOYO, deployment can
  provision worker and broker domains through its executable/domain
  transitions and apply path permissions to each. Review the paths the
  broker actually resolves under its domain. Validate the resulting
  domains and rules in a deployment-owned fixture.

Both integrations depend on host-provisioned policy. Fibrewall currently
installs neither policy and makes no filesystem guarantee specific to
either integration. A future adapter can report observed enforcement
separately from requested policy, with unverified or unavailable
capabilities kept explicit.

## CI acceptance

On GitHub Actions, build the existing `sbx_test` target and run
`ASAN_OPTIONS=detect_leaks=0 SBX_TEST_AREA=paths TMPDIR="$RUNNER_TEMP" ./build/sbx_test`
on native Linux. The path checks require `fchmodat2` to return
`ENOSYS`, `fchmodat` to change the mode of a temporary file under a
writable rule, and `fchmodat` to return `EACCES` under a read-only rule.
For coverage of the build-header fallback, use a Linux runner whose
kernel implements `fchmodat2` and build with headers that omit its
definition. The Linux and Android CI jobs run the full suite, which
includes these path checks.
