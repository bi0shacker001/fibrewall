# Evaluating a versioned confinement policy

A host states the guarantees it requires or prefers and the residual
authority it forbids. Version 1 reuses the guarantee and residual bits
in `include/sbx_contract.h` for filesystem, execution, network, IPC,
devices, resources, identity, diagnostics, and teardown. Initialize the
policy and evidence structures with their size and
`SBX_CONTRACT_VERSION_1`. Initialize the result with its size.

`sbx_contract_evaluate` compares the policy with evidence for one
configuration. The trusted host or backend supplies evidence. A planned
configuration supports a conditional decision before setup. An
enforcement claim requires evidence about mechanisms that were
successfully installed for that instance before it runs untrusted code.
The evaluator itself performs no setup or probing.

| Return | Meaning |
| --- | --- |
| `0` | Every required guarantee is established and every forbidden residual is established absent. Missing preferences remain in the result. |
| `-EPERM` | A requirement is unsubstantiated, or a forbidden residual is present or unverified. The result identifies each of those cases. |
| `-ENOTSUP` | No backend assessment was supplied. All requested guarantees are missing and all forbidden residuals are unverified. |
| `-EINVAL` | The policy, evidence, or result buffer is malformed. Unsupported versions, unknown bits, and evidence that marks a residual both present and absent are rejected. |

The evaluator is linked by the existing Linux and Android builds. A
Linux or Android host selecting an unassessed backend can pass NULL
evidence to get the unsupported report. The current Windows build
does not export this evaluator. Existing callers of `sbx_negotiate`,
`sbx_lockdown_checked`, and the platform launch APIs retain their
existing behavior. The legacy report's residual mask alone provides
no evidence of absence for omitted bits.

## Proposed integration points

- A launch adapter should produce plan evidence from the exact options
  and runtime probes, then produce installed evidence from mechanism
  results before releasing the worker. Each backend owns those facts.
  Windows needs a shared-build entry for the evaluator and a native
  evidence producer.
- Network adapters should report destination filtering only when every
  relevant path is covered. Proxy availability, protocol visibility and
  enforceable filtering are distinct facts. Add vocabulary before
  reporting new guarantees such as L7 coverage.
- The rules and observation lanes should publish event availability and
  audit coverage alongside the contract. They should propose new
  guarantee bits only for properties that the trusted backend can
  establish.
- A versioned JSON serializer can use the structured result and evidence
  once a backend adapter defines their lifecycle.

The first adapter can cover a narrow seccomp property, such as the
global ioctl allowlist in enforcing mode, and exercise both successful
installation and a rejected policy through a checked launch.

## CI acceptance

Use the existing GitHub Actions Linux build. In its test environment,
run `SBX_TEST_AREA=contract TMPDIR="$RUNNER_TEMP" ./build/sbx_test`
and require exit status 0. The full Linux and Android CI suite also
runs this area. The contract checks cover absent and incomplete backend
evidence, invalid inputs, advisory preferences, and the existing
checked-lockdown success and refusal paths.
