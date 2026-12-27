/*
 * The confinement contract: a consumer states the guarantees it requires,
 * prefers and forbids; the library reports what a given policy and options
 * would actually enforce on this backend, what they rule out, and what
 * authority would remain. A required guarantee that cannot be met fails
 * before any untrusted code runs. Nothing is downgraded silently.
 *
 * This is the effective-enforcement report of the sandbox review
 * (Droidtop/tracker#651, finding A-26). It is additive: sbx_lockdown()
 * and the rest of sbx.h are unchanged, and a host that does not use this
 * header keeps working as before.
 *
 * Built on Linux and Android. The Windows backend's report lands
 * separately; the guarantee and residual bits below are the shared
 * vocabulary, so they are defined on every platform.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#ifndef SBX_CONTRACT_H
#define SBX_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#include "sbx.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Guarantees: properties the worker cannot violate, each enforced by a
 * named mechanism. A dry run predicts those bits from the proposed options.
 * Only a successful checked lockdown reports the bits as installed. Bits
 * are only ever added; a bit's meaning never changes.
 */
#define SBX_G_CONFINED_BEFORE_CODE  (1ull << 0)  /* no worker instruction runs before enforcement */
#define SBX_G_FS_MEDIATED           (1ull << 1)  /* every path operation is decided by the broker */
#define SBX_G_FS_NO_PREOPENED       (1ull << 2)  /* no descriptor to a file outside the rules at launch (inventory checked) */
#define SBX_G_NET_NONE              (1ull << 3)  /* no new network sockets, including loopback */
#define SBX_G_NET_MEDIATED          (1ull << 4)  /* every network endpoint is decided per call (brokered) */
#define SBX_G_IPC_NONE              (1ull << 5)  /* no IPC to processes outside the worker, beyond granted handles */
#define SBX_G_IPC_MEDIATED          (1ull << 6)  /* IPC endpoints decided per call */
#define SBX_G_SIGNALS_SELF          (1ull << 7)  /* signals only to the worker itself, or its own brokered tree */
#define SBX_G_EXEC_NONE             (1ull << 8)  /* no new program image */
#define SBX_G_EXEC_CONFINED         (1ull << 9)  /* every new image is confined from its first instruction */
#define SBX_G_CHILDREN_NONE         (1ull << 10) /* no child processes */
#define SBX_G_TREE_TEARDOWN         (1ull << 11) /* the whole tree dies when the authority goes */
#define SBX_G_IDENTITY_SEPARATE     (1ull << 12) /* an OS principal other than the host's */
#define SBX_G_IDENTITY_LEAST        (1ull << 13) /* the least-privileged such principal the system has */
#define SBX_G_IDENTITY_PER_INSTANCE (1ull << 14) /* no other worker shares the principal or its grants */
#define SBX_G_NO_DEVICES            (1ull << 15) /* no device descriptors (GPU, binder) held */
#define SBX_G_LIMIT_MEMORY          (1ull << 16)
#define SBX_G_LIMIT_CPU             (1ull << 17)
#define SBX_G_LIMIT_PROCESSES       (1ull << 18)
#define SBX_G_LIMIT_FILES           (1ull << 19) /* descriptors / handles */
#define SBX_G_BROKER_BUDGET         (1ull << 20) /* a worker's outstanding broker requests are bounded */
#define SBX_G_NOT_LEARNING          (1ull << 21) /* enforcing: learning mode is off */
#define SBX_G_NO_TRACE_CONTENT      (1ull << 22) /* diagnostics record no paths or arguments */
#define SBX_G_MITIGATIONS           (1ull << 23) /* platform process mitigations applied */
#define SBX_G_NET_FILTERED          (1ull << 24) /* no worker socket can reach an address the broker did not decide:
                                                    connects, accepts and addressed sends all go to the broker
                                                    (SBX_LOCK_NET_FILTER); the destinations are the policy's
                                                    rules (sbx_policy_net_rule). Added in 0.2.0 */
#define SBX_G_IOCTL_ALLOWLIST       (1ull << 25) /* every ioctl's request is on a declared allowlist, on every descriptor
                                                    (sbx_lockdown_options.ioctl_allow). Added in 0.5.0 */

/*
 * Residual authority: what the worker still has that a guarantee above
 * would remove. Reported so a consumer can show it, and a strict consumer
 * can forbid it.
 */
#define SBX_R_HOST_UID              (1ull << 0)  /* runs as the host's uid */
#define SBX_R_HOST_SELINUX_DOMAIN   (1ull << 1)  /* the host app's SELinux domain (Android) */
#define SBX_R_BINDER                (1ull << 2)  /* may hold a binder/hwbinder descriptor */
#define SBX_R_GPU                   (1ull << 3)  /* may hold a GPU device descriptor */
#define SBX_R_INHERITED_HANDLES     (1ull << 4)  /* may hold descriptors not in a declared inventory */
#define SBX_R_UID_SOCKETS           (1ull << 5)  /* may reach any socket of its uid (SBX_LOCK_SOCKETS) */
#define SBX_R_UID_SIGNALS           (1ull << 6)  /* may signal any process of its uid (SBX_LOCK_SIGNALS) */
#define SBX_R_NETWORK_ANY           (1ull << 7)  /* own inet sockets, any destination (SBX_LOCK_INET) */
#define SBX_R_SHARED_PRINCIPAL      (1ull << 8)  /* the principal may be shared with other workers */
#define SBX_R_PERSISTENT_GRANTS     (1ull << 9)  /* grants may outlive the worker */
#define SBX_R_KERNEL_SURFACE        (1ull << 10) /* always: allowed system calls remain kernel attack surface */

struct sbx_requirements {
    uint32_t size;      /* sizeof(struct sbx_requirements); fields are only ever appended */
    uint64_t required;  /* SBX_G_*: the launch fails, before any worker code, unless every one is effective */
    uint64_t preferred; /* SBX_G_*: reported either way; does not fail the launch */
    uint64_t forbidden; /* SBX_R_*: the launch fails if any would remain or the backend cannot interpret them */
};

/* A report's evidence stage. Unknown or unrecognized values attest nothing. */
#define SBX_REPORT_UNKNOWN              0u
#define SBX_REPORT_PLANNED              1u  /* negotiation only, including policy refusal */
#define SBX_REPORT_APPLIED              2u  /* checked enforcing lockdown returned success */
#define SBX_REPORT_INSTALL_FAILED       3u  /* checked lockdown tried and returned an error */
#define SBX_REPORT_LEARNING             4u  /* advisory learning installed; no confinement attested */

struct sbx_report {
    uint32_t size;             /* set by the caller to sizeof(struct sbx_report) */
    uint64_t effective;        /* planned or applied SBX_G_*, according to stage; zero on installation error */
    uint64_t unavailable;      /* SBX_G_* asked for (required or preferred) that are not effective */
    uint64_t residual;         /* SBX_R_* from the proposal; it does not describe a failed installation */
    uint64_t blocking;         /* SBX_G_* the options themselves rule out (e.g. SBX_LOCK_SOCKETS rules out SBX_G_NET_NONE) */
    char backend[32];          /* the backend's name, e.g. "linux-seccomp-broker" */
    uint32_t backend_version;  /* SBX_VERSION_MAJOR<<16 | MINOR<<8 | PATCH */
    uint8_t policy_digest[32]; /* SHA-256 over the policy image, flags and selected options. May change with the backend or library version. */
    int launch_result;         /* 0, or the negative errno the (attempted) launch failed with */
    char reason[128];          /* why negotiation or installation failed, in words */
    uint32_t stage;            /* SBX_REPORT_*; initialize to UNKNOWN before calling older libraries */
};

#ifndef _WIN32
/*
 * A dry run: what a launch with these options and policy would enforce on
 * this backend, filled into *report, without starting or locking anything.
 * options points to a struct sbx_lockdown_options on Linux and Android.
 * Returns 0 when every required guarantee would hold and no forbidden
 * residual would remain, -EPERM when not or when a forbidden residual is
 * unknown (report->reason says why), or another negative errno for a
 * malformed argument. Malformed options or requirements leave stage UNKNOWN
 * and no effective guarantees. A valid proposal has stage PLANNED.
 * Callers must not use it to attest confinement. A learning proposal is
 * advisory: it can negotiate without enforcement requirements, reports no
 * effective guarantees, and may leave network, socket, and signal access.
 */
int sbx_negotiate(const struct sbx_policy *policy, const void *options, const struct sbx_requirements *requirements,
                  struct sbx_report *report);

#define SBX_CONTRACT_VERSION_1 1u

/* Version 1 uses the SBX_G_* and SBX_R_* vocabulary above. */
struct sbx_contract_policy {
    uint32_t size;
    uint32_t version;
    uint64_t required;
    uint64_t preferred;
    uint64_t forbidden;
};

/*
 * Evidence for one configuration, supplied by the trusted host/backend.
 * Evidence about a plan is conditional; use evidence from installed
 * mechanisms for an enforcement claim. Omitted bits are unverified.
 */
struct sbx_contract_evidence {
    uint32_t size;
    uint32_t version;
    uint64_t guarantees;      /* SBX_G_* established by the evidence */
    uint64_t residual_present; /* SBX_R_* known to remain */
    uint64_t residual_absent;  /* SBX_R_* known to be absent */
};

struct sbx_contract_result {
    uint32_t size;             /* initialize to sizeof(struct sbx_contract_result) */
    uint32_t version;          /* filled by the evaluator */
    uint64_t missing_required;
    uint64_t missing_preferred;
    uint64_t forbidden_present;
    uint64_t forbidden_unverified;
};

#ifndef _WIN32
/*
 * Compare a versioned policy with backend evidence. This neither probes nor
 * installs enforcement. NULL evidence means the backend has no assessment.
 * Returns 0 for a match, -EINVAL for malformed input, -ENOTSUP for NULL
 * evidence, or -EPERM for unmet requirements or present/unverified forbidden
 * residuals. With a valid result buffer, the result is reset on every call.
 * Input structs must carry their size and SBX_CONTRACT_VERSION_1. Larger
 * buffers are accepted; only the version 1 fields are accessed.
 */
int sbx_contract_evaluate(const struct sbx_contract_policy *policy, const struct sbx_contract_evidence *evidence,
                          struct sbx_contract_result *result);

/*
 * sbx_lockdown with a contract. It first negotiates: if a required
 * guarantee would be missing or a forbidden residual would remain, it
 * returns -EPERM and installs nothing, so the caller must not run
 * untrusted code. Otherwise it locks down and fills *report with what was
 * installed. Successful learning has stage LEARNING and no effective
 * guarantees. An installation error leaves no attested guarantees and does
 * not establish whether the process was partially changed. The caller
 * must stop rather than run untrusted code. requirements may be NULL (no
 * requirement), and report may be NULL (no report). sbx_lockdown() is
 * unchanged and equivalent to this with no requirements and no report.
 */
int sbx_lockdown_checked(int broker_fd, const struct sbx_lockdown_options *options,
                         const struct sbx_requirements *requirements, struct sbx_report *report);
#endif

#ifdef __cplusplus
}
#endif

#endif
