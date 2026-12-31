<h1 align="center">Fibrewall</h1>

<p align="center">
  <b>A process sandbox for Linux and Android, in C.</b><br>
  No root, no user namespaces, no Landlock. It runs on the 4.19 kernels handhelds ship with.
</p>

<p align="center">
  <a href="https://github.com/bi0shacker001/fibrewall/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/bi0shacker001/fibrewall/ci.yml?branch=main&label=ci&style=flat-square"></a>
  <img alt="Linux and Android" src="https://img.shields.io/badge/Linux%20%C2%B7%20Android-26%2B-3ddc84?style=flat-square">
  <img alt="Language: C" src="https://img.shields.io/badge/language-C-555555?style=flat-square">
  <a href="LICENSE"><img alt="License: GPL-3.0-or-later" src="https://img.shields.io/github/license/bi0shacker001/fibrewall?style=flat-square"></a>
  <img alt="Status: early" src="https://img.shields.io/badge/status-early-d69e2e?style=flat-square">
</p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-blocks">What it blocks</a> ·
  <a href="#status">Status</a> ·
  <a href="#build">Build</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="#licence">Licence</a>
</p>

Fibrewall confines a process that runs untrusted code, such as a game engine plugin, so that it can only touch the files you allow. A trusted process answers each file request from a policy you write. It is used by [droidtop](https://github.com/Droidtop/droidtop) and [Enginehost](https://github.com/Droidtop/enginehost), each of which vendors it.

## How it works

```
  confined process                          trusted process
  ----------------                          ---------------
  sbx_lockdown(fd)                          sbx_broker_start(policy, fd)
  seccomp-bpf on every thread               policy: path rules, aliases,
        |                                           your decider, audit
        |  open("/game/data.bin")                   |
        |  traps, goes over a Unix socket  ---->    checks the rules, opens the
        |                                           file itself
        |  <---- file descriptor (SCM_RIGHTS)
```

After lockdown, no system call can name a file by itself. Each one traps and is forwarded to the broker. Calls on descriptors the process already holds are untouched, so a GPU driver keeps its device.

| Piece | What it does |
|---|---|
| **Lockdown** `sbx_lockdown` | Called first in the confined process. Installs the filter on every thread. |
| **Broker** `sbx_broker_*` | Runs in a trusted process and answers each request from a policy. |
| **Path rules** | Read, or read and write, with optional case-insensitive lookup. |
| **Aliases** | A folder handed over under a fixed name. |
| **Decider and audit** | Your callbacks: grant or refuse each access, and log it. |

The broker resolves paths itself and makes each call relative to a parent directory it has opened and checked, so a symlink swapped in mid-call cannot lead outside the rules. The design follows Chromium's Linux syscall broker and Android's minijail policies. The reasoning is in [docs/design.md](docs/design.md).

## What it blocks

Refused outright: sockets (a process that needs the network can be given inet sockets, and only those, with `SBX_LOCK_INET`, or have the broker make, connect, bind, listen and accept them under its own identity with `SBX_LOCK_NET_BROKERED`, for an Android isolated process that may create none; with `SBX_LOCK_NET_FILTER` as well, only to the destinations the host's rules name, with names resolved by the broker alone and everything else refused and logged), `execve`, `ptrace`, namespaces, mounts, `io_uring`, `bpf`, signals to other processes and foreign system-call ABIs.

An end-to-end test runs escape attempts first without the sandbox, as a control, and then confined, and checks that each one fails. It also races a symlink against the broker and checks that a file outside the rules is never touched.

## Status

Early. Built today:

- the lockdown and the broker;
- the end-to-end and escape-attempt test, run in CI on Linux and on the Android emulator (API 28 and 34);
- on Windows, `sbx_spawn` into an AppContainer and job object with an explicit broker (`sbx_open`), and its escape suite in CI ([design](docs/design.md#windows-design-2026-10-23-droidtoptracker606)). macOS is later;
- for a tree of processes such as Wine: `sbx_broker_listen` and `libsbx_child.so`, exec through the broker (`SBX_LOCK_EXEC` and the static `sbx-exec` loader), and the `SBX_LOCK_CONTAIN` preset, which restricts the file system view only.

Not built yet:

- minijail policy files, for per-process allowlists;
- the zones' owner questions (docs/zones.md, "Questions for the owner"): built with the design's proposals until answered;
- the `native` launcher, a binder-less process that keeps the GPU;
- the Android AAR with its Kotlin API.

### Releases

- **v0.7.1** (2026-12-31): correct contract evidence reporting and distinguish
  planned, applied, failed, and advisory learning stages; preserve the existing
  report prefix for callers built against v0.7.0. Add a versioned policy/evidence
  evaluator, reject incomplete or contradictory guarantees, and harden network
  rule parsing and the brokered `fchmodat2` fallback. Existing entry points and
  stable tags remain unchanged.
- **v0.7.0** (2026-12-12): restrictions that go on and off while the program
  runs (`include/sbx_switch.h`). A program starts confined with only chosen
  paths protected and hidden, and the host turns further restrictions on and off.
  On Linux with unprivileged user namespaces the kernel enforces them at nearly
  full speed; elsewhere, Android included, the broker does. New calls only:
  nothing existing changes.
- **v0.6.5** (2026-12-12): the sandbox protects itself. A confined process can
  never write, replace or move the host program, `sbx-exec` or
  `libsbx_child.so`, whatever the policy grants or the decider answers.
- **v0.6.4** (2026-12-12):
  - Statically linked programs can open and connect sockets when the network is filtered by rules; they got `ENOSYS`. Names still need a proxy: their UDP lookups are not answered.

- **v0.6.3** (2026-12-11):
  - Security: a read-only or denied rule inside a writable one could be got around by renaming a folder above it, or by renaming or linking another folder into that name. Both are now refused. Hosts that nest such rules should update.
  - Statically linked programs can `connect` and `bind` with `SBX_LOCK_UNIX`, so they keep their network when Unix sockets are brokered.

- **v0.6.2** (2026-12-11): fixes for running whole program trees (shells, Node, Codex) confined:
  - With `SBX_LOCK_NET_FILTER`, programs can be exec'd again: the broker's descriptor keeps its number across the exec.
  - `signal(SIGSYS, SIG_DFL)` succeeds and changes nothing, so libuv (Node) can start programs.
  - Statically linked programs can create, rename and remove files, change folder and exec.
  - The descriptors that cross an exec sit on high numbers, where a shell redirect does not overwrite them.
  - `argv` and the environment are laid out as the kernel does, so setting the process title no longer crashes (npm did).

- **v0.6.1** (2026-11-05): the rest of the code-quality review ([Droidtop/tracker#767](https://github.com/Droidtop/tracker/issues/767)):
  - `sbx_attach_from_environment` refuses an over-long broker path, token, helper or library (`-ENAMETOOLONG`) instead of cutting it to a different one.
  - One check of `sbx_open`'s flags, shared by Linux and both Windows sides.
  - One table of brokered calls, with sbx-exec's subset checked against it.
  - The end-to-end test is split by area (`SBX_TEST_AREA` runs one).

- **v0.6.0** (2026-11-05): the GPU proxy on Linux, and the first review fixes ([Droidtop/tracker#815](https://github.com/Droidtop/tracker/issues/815), [#767](https://github.com/Droidtop/tracker/issues/767)):
  - `sbx_policy_add_gpu_proxy`: a confined process's Mesa virgl (GL) or venus (Vulkan) driver reaches the GPU through a vtest renderer of its own, started confined for each connection and reachable by nothing else. The process holds no GPU node.
  - The listener closes its descriptor only when the listener is freed, gives a connection 5 seconds to greet, and serves at most 64 connections at once.
  - The filter is built by per-concern emitters with computed jumps, and rules that could never match are gone. A side-by-side run over 211 million inputs showed the same decisions as before.

- **v0.5.0** (2026-11-05): an ioctl allowlist, the first piece of the GPU proxy design ([Droidtop/tracker#815](https://github.com/Droidtop/tracker/issues/815); [docs/design.md](docs/design.md), "The GPU"):
  - `sbx_lockdown_options.ioctl_allow`: any ioctl whose request is not listed is refused, on every descriptor. A GPU descriptor received back under a new number gains nothing. The list is the host's, found with `SBX_LOCK_LEARN`, which records each unlisted request (`allowed_by` "ioctl_allow").
  - `SBX_G_IOCTL_ALLOWLIST` in the contract.

- **v0.4.0** (2026-11-05): fewer and cheaper broker round trips ([Droidtop/tracker#791](https://github.com/Droidtop/tracker/issues/791); [docs/design.md](docs/design.md), "Performance"):
  - `sbx_list_stat`: a folder's entries with their metadata in one request. Under lockdown, a 100k-file metadata walk takes 0.16 s instead of 4.9 s.
  - The broker keeps the folders it resolved for two seconds, so a call in a folder it has just seen checks only the last name. A stale entry can only refuse.
  - `sbx_bench`, the benchmark, runs in CI and ships in `probe-latest` for the rig.

- **v0.3.0** (2026-11-05): bounded zones ([Droidtop/tracker#651](https://github.com/Droidtop/tracker/issues/651); [docs/zones.md](docs/zones.md)):
  - `include/sbx_zones.h`: the catalogue of eleven entries, the five shipped profiles (Locked, Careful as the default, Balanced, Relaxed, Open), a person's own profiles parsed from text, and `sbx_zone_apply`, which turns one profile for one program into path rules, network rules and lockdown flags, and a decider that answers from the zone, the person's stored answer, then the host's prompt.
  - `SBX_PARK`: a decider that has to ask a person parks the request on a thread of its own (`sbx_access.parked`); only the asking thread of the program waits.
  - `sbx_access.net_name`: the name the broker resolved a network call's address for, so a question can name the host.

- **v0.2.0** (2026-11-05): network filtering ([docs/design.md](docs/design.md), "Network filtering"):
  - `sbx_policy_net_rule`: a host declares, per sandboxed process, the destinations it may reach, as lines such as `allow out tcp example.com port 443`, `allow in tcp loopback port 8384` or `allow dns any`: by address, prefix, `loopback`, `local` or `internet`, or by name; by port and protocol; allow, deny or ask the decider. The first rule that matches answers; anything else is refused, and the audit names the rule (`sbx_access.net_rule`, "no rule").
  - `SBX_LOCK_NET_FILTER`, with `SBX_LOCK_NET_BROKERED`: no socket the process holds can be pointed at an address the broker did not decide. connect and accept always go to the broker, the handler's gateway included; a send that names an address, every `sendmsg` and every `sendmmsg` trap; `MSG_FASTOPEN` is refused; the broker's own socket cannot be closed or replaced.
  - DNS through the broker: names a rule allows are resolved by the broker, which answers bionic's `getaddrinfo` (netd's protocol), DNS over TCP and `sbx_resolve` itself; UDP to port 53 is refused.
  - `SBX_G_NET_FILTERED` in the contract.

- **v0.1.7** (2026-10-24): each open of an own-opened device after lockdown takes one of three spare descriptors opened with it, an open file of its own; binder maps each open file once, and duplicates collided with EBUSY ([Droidtop/tracker#550](https://github.com/Droidtop/tracker/issues/550)).

- **v0.1.6** (2026-10-24): `process_vm_readv` of the process's own memory is allowed. ART's SafeCopy reads so before it accepts a SIGSEGV as an implicit null check; refused, every null receiver in Java killed a locked-down process ([Droidtop/tracker#550](https://github.com/Droidtop/tracker/issues/550)). Any other process's memory stays refused.

- **v0.1.5** (2026-10-24): `sbx_trace_fault` reaches the faulting thread's callers where the unwinder stops at the signal chain, by walking its frame records (arm64 x29, x86_64 rbp) and the leaf's link ([Droidtop/tracker#550](https://github.com/Droidtop/tracker/issues/550)).

- **v0.1.4** (2026-10-24): 64-bit only, the owner's rule ([Droidtop/tracker#646](https://github.com/Droidtop/tracker/issues/646)):
  - the library builds for x86_64 and arm64 (Linux and Android arm64-v8a, x86_64). On any other architecture `lockdown.c` stops at an `#error`; the ENOSYS stubs that let 32-bit hosts link are gone, and CI no longer builds armeabi-v7a or x86.

- **v0.1.3** (2026-10-24), for cores that die of a segmentation fault under Enginehost's lockdown ([Droidtop/tracker#550](https://github.com/Droidtop/tracker/issues/550)):
  - `sbx_trace_fault`: a fatal signal noted in the trace ring with its address, the faulting place and an unwind of its callers, each named by library and symbol; the ring's version is 2 ([docs/design.md](docs/design.md), "When a trap kills").

- **v0.1.2** (2026-10-23), for Ren'Py under Enginehost's lockdown ([Droidtop/tracker#550](https://github.com/Droidtop/tracker/issues/550)):
  - `SBX_LOCK_WATCH`: inotify marks decided and added by the broker, scoped to readable paths and narrowed to a folder's own events where it holds a name the process may not read ([docs/design.md](docs/design.md), "SBX_LOCK_WATCH").

- **v0.1.1** (2026-10-23), a program tree such as Wine, end to end ([Droidtop/tracker#470](https://github.com/Droidtop/tracker/issues/470)):
  - `#!` scripts run under `SBX_LOCK_EXEC`, as the kernel runs them, with the interpreter decided by the broker;
  - the first process of a tree attaches with `SBX_LOCK_CONTAIN` from the environment: `SBX_EXEC_HELPER` and `SBX_CHILD_LIBRARY` name `sbx-exec` and `libsbx_child.so`;
  - a test of the system shell running `cat`, `ls`, a nested shell, a pipe and a `#!` script, each image confined, also in learning mode and attached from the environment, on Linux, arm64 and the emulators;
  - on Windows, a test that a decider can grant one open and refuse the next with `-EACCES`, and the C runtime left to the consumer (`SBX_MSVC_STATIC_RUNTIME`);
  - a host guide for running a program tree, in [docs/design.md](docs/design.md).

- **v0.1.0** (2026-10-23), the library half of [Droidtop/tracker#584](https://github.com/Droidtop/tracker/issues/584) piece 0:
  - `SBX_LOCK_LEARN`, with learning records that name the flag that would allow each call (`allowed_by`);
  - `SBX_LOCK_INET`, `SBX_LOCK_UNIX`, `SBX_LOCK_PATHOPS`, `SBX_LOCK_INOTIFY`, `SBX_LOCK_SOCKETS`, `SBX_LOCK_SIGNALS`, `SBX_LOCK_SIGNAL_TREE`, `SBX_LOCK_EXEC` and `SBX_LOCK_AUDIT`, and the `SBX_LOCK_CONTAIN` preset;
  - `sbx_broker_listen`, `sbx_attach` and `libsbx_child.so`, and `sbx-exec` for arm64-v8a and x86_64;
  - `sbx_trace`;
  - the Windows backend.

  A host using `SBX_LOCK_EXEC`, or `SBX_LOCK_CONTAIN`, which includes it, ships `sbx-exec` and `libsbx_child.so` where they can be executed (on Android, the app's native-library folder). It passes their absolute paths in `sbx_lockdown_options`.

## Build

```sh
cmake -S . -B build && cmake --build build
TMPDIR=/tmp ./build/sbx_test
```

On Windows: `cmake -S . -B build && cmake --build build --config Release && build\Release\sbx_test_win.exe`.

For Android, add the NDK toolchain file: `-DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26`.

Consumers vendor this repository at a pinned commit and add it with `add_subdirectory`. The API is in [include/sbx.h](include/sbx.h).

## FAQ

**Why not Landlock or user namespaces?**
Landlock needs kernel 5.13 or newer, is off in GKI kernels and is not in Android's app seccomp allowlist. Unprivileged user namespaces are usually compiled out, and SELinux forbids an app any capability in one. seccomp-bpf is available, so that is what this uses.

**Is it a full security boundary?**
It is a file and system-call wall. The reasoning, and what it does not cover, is in the "What it does not stop" section of [docs/design.md](docs/design.md).

**Does it need root?**
No.

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE). Vendored third-party code, when added, keeps its own licence in its own directory.
