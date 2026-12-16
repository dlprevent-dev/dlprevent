# Can Linux refuse a copy or move before it happens?

**Recommendation.** Investigate same-filesystem renames first, on a small
set of managed filesystems. Treat general copy prevention as a separate
research question. Neither capability ships with the agent.

## Where the decision has to happen

The [fanotify permission events](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)
used by the open guard can refuse a read to a known class of programs.
At that point the destination may not exist. A rename notification or
the close of a written file arrives too late to prevent access. Removing
the result cannot revoke data read through an already open descriptor.

A same-filesystem rename is a narrower problem. A Linux Security Module
(LSM) can examine both parents before the filesystem commits the operation.
A policy would need stable file and mount identities, correct treatment of
subtrees, exchange operations and aliases, and explicit rules for moves
within or between protected roots. Hard-link creation needs separate coverage.
A move across filesystems behaves as a copy followed by removal.

## Why a copy is harder

A process can open a destination before reading the source, reuse an open
descriptor, pass data to another process or map files into memory. A filename
match after a write is useful evidence for an alert. It cannot justify a
kernel veto on its own. Tracking readers and restricting their future writes
would also affect unrelated saves, editor temporary files and backups.
Kernel-assisted copying, shared memory, asynchronous writes and remote
filesystems all need separate coverage tests. Define the policy around
specific workloads and destinations where that trade-off is acceptable.

## Deployment and decision criteria

[LSM BPF programs](https://docs.kernel.org/bpf/prog_lsm.html) can attach
privileged policy to kernel security hooks. Check the actual vendor kernel,
active LSM list, BTF, hook support and permissions on every deployment
image. The fanotify tests establish none of those prerequisites. Keep
SELinux enforcing on EL9 and AppArmor enabled where deployed. Avoid a
dependency on boot changes or a custom kernel in the initial evaluation.

Start with audit-only decisions on disposable guests. Compare predicted
denials with application results for editors, backup and restore, large
trees, links, concurrent renames and removable storage. Measure false
positives, tail latency and event loss. Require bounded kernel state,
an explicit failure policy, a tested rollback path and no weakening of
existing LSM decisions. Proceed to an opt-in trial only for operations with
verified coverage and an agreed recovery procedure. Otherwise retain the
current detection and post-write actions.
