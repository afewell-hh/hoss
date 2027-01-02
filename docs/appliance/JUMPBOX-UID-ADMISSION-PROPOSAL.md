# Jumpbox frontend process-budget / UID admission: design proposal

**Status: PROPOSED. NOT IMPLEMENTED. NOT ACCEPTED.** Refs #83 / epic #78. Written against head `2bb143a68ec737cb83c74a8b33081bbccfa5bc7b`. Nothing here changes code, tests, contracts, workflows, manifests, builds or runtime. No UID remap, range reduction or compatibility change is made or authorized. The lead decides. This document does **not** accept the 224-task bound, any impossibility claim, an alias-UID design or a weaker fallback. Every numeric bound is derived from cited source or marked **BLOCKED**.

**Legend.** EVIDENCE = committed source at 2bb (path:line) or lead-reported artifact. ASSUMPTION = believed, not verified. UNVERIFIED = recalled kernel/OpenSSH behaviour not verified on the actual Flatcar kernel / packaged OpenSSH. BLOCKED = cannot be set without missing evidence. "Lead-retrieved" sources were fetched by the lead on 2026-12-24 and are cited from the dispatch; the author of this document did not fetch them.

## 1. Current design: what it does and does not establish
EVIDENCE (`appliance/jumpbox/image/hoss_broker.py`):
- Front operator accounts use the same unix UID as that identity's backend operator (lines 66-72). `RLIMIT_NPROC` is counted per real UID, so front and backend tasks share one counter. `OP_NPROC = 64+12+4 = 80` (72-76), applied to sshd at line 687.
- The 12-task front figure counts admitted relays only. Broker admission runs after sshd has authenticated and forked session tasks; `MaxSessions` is per connection; `MaxStartups` covers unauthenticated connections only (83-92). The source itself concludes pod headroom "is therefore NOT established by per-uid limits".
- `FRONT_POD_PIDS = 256`, `FRONT_PIDS_HEADROOM = 32` (79-80) are the only pod-wide bound. `front_pod_worst_case` (110-118) adds control tasks as constants, not an enumerated role list.

The unchanged architecture does not establish its stated bound for authenticated-but-not-admitted connections or for overlap during teardown. This document does not claim that no alternative can work.

## 2. Candidate: broker-owned accept + stock `sshd -i`
PROPOSED only. The broker (PID 1, root) owns the listening socket on 2200 instead of supervising a listening sshd (`FRONT_SSHD`, line 60). For each accepted connection it starts one stock `sshd -i` with the socket as stdin/stdout. No custom SSH protocol.

### 2.1 Knowledge limits
Pre-authentication the broker knows only the TCP peer, not the operator UID, so a per-UID reservation before creating the sshd worker is impossible. Two tiers: (1) a global *connection slot* (`K_CONN`) taken at `accept()` before the child exists, broker-owned; (2) the existing per-logical-UID *relay slot* (4) taken post-auth from `SO_PEERCRED` of the `hoss-front` client (`peer_uid`, `Admission`).

### 2.2 Connection-slot state machine
| State | Entered when | Exit |
|---|---|---|
| FREE | initial | accept with a free slot |
| RESERVED | slot taken, child not yet created | fork ok -> PREAUTH; fork fails -> FREE |
| PREAUTH | `sshd -i` running | auth ok -> ADMITTED_CONN; fail/timeout (LoginGraceTime) -> TEARDOWN |
| ADMITTED_CONN | authenticated | relay request -> relay slot; refusal -> that channel's client exits non-zero; all channels end -> TEARDOWN |
| NO_CHANNEL | authenticated, no session channel | stock options do not bound this beyond ClientAlive*; a broker-imposed idle deadline is needed (value BLOCKED) |
| MUX | one connection, several channels | each channel needs its own relay slot; see 4.3 |
| CANCEL | client EOF, deadline, operator removal | -> TEARDOWN |
| TEARDOWN | cancel/exit | live tasks still count; -> FREE only when 2.3 holds |

### 2.3 Release condition: ownership through complete reap (BLOCKED, gap kept explicit)
A slot may be released only when every task of that connection is known to have exited. Reaping the direct `sshd -i` child alone does not prove its session descendants exited; neither does client EOF. A process-group kill is insufficient because sshd may `setsid` for pty sessions (UNVERIFIED). The pod capability set (`CHOWN SETUID SETGID SYS_CHROOT KILL`) provides no per-connection cgroup/pidfd/PID-namespace delegation; this document invents none and proposes no cross-UID `/proc` enumeration. Decision D3 is **BLOCKED** on one of:
- (a) structural proof that the packaged `sshd -i` exits only after all session descendants exit and that `sh`/`hoss-front` cannot outlive it. Needs source reading of the actual package version and own-workload observation; attribution of re-parented orphans without `/proc` is unavailable, so this likely reduces to (b).
- (b) fail-closed container restart as the only complete teardown (PID 1 exit destroys the PID namespace). A slot unreleasable after `GRACE` triggers broker exit; all sessions drop.
- (c) a leaked slot stays consumed until restart.

Rejected: releasing on EOF, on direct-child exit only, or on a timer while descendants may live; and spending the 32 spare tasks on uncounted leftovers.

## 3. Distinct frontend UIDs (decision D4 BLOCKED; not authorized)
Purpose: give front tasks a separate `RLIMIT_NPROC` counter from the backend's.

### 3.1 Existing UID facts (EVIDENCE)
Host agent/topology accept `20001..3999999999` excluding 65534 (`hoss-topology:46,260`); `hoss-backend-entry:32` accepts `>=20001` and `<4000000000`; the legacy ledger regex is `^[1-9][0-9]{4,9}$`, min 20001 (`hoss-jumpbox:129,133`). Front staging forbids base-image UIDs, 19001 and the ops GID (`hoss_front_stage.py:143,156`), `MIN_UID=20001` (40), and writes `name:x:<uid>:20000` (249). Route files are keyed by that UID (`load_routes`, 620).

Logical domain size: `20001..3999999999` is 3,999,979,999 values; the reserved 65534 lies inside it and is excluded, so the supported logical domain is **3,999,979,998** values.

### 3.2 Alias pool does not preserve lifetime capacity
A kernel UID is 32-bit with 4294967295 invalid; candidate aliases above the logical range are at most `4000000000..4294967294` = 294,967,295 values (assuming no user-namespace remapping, ASSUMPTION; other pods' UIDs share the real-UID counter and are unknown, BLOCKED). That pool is far smaller than the logical domain. A finite, never-reused alias pool therefore **exhausts after enough retired identities** whatever the active count; eight simultaneously active identities does not bound lifetime churn. Either (i) alias exhaustion becomes a new lifetime capacity limit narrower than today's ledger (a contract change), or (ii) aliases are reused, which breaks the never-reuse invariant. Neither is approved. Exhaustion, if it occurs, is a capacity condition that must refuse new identities fail-closed; it is not necessarily corruption, and must be distinguished from a corrupt/missing table.

**D1 (lower the supported logical range) and D4 (adopt distinct UIDs) remain BLOCKED.** No approved UID range reduction and no alias reuse. If ever adopted, these invariants must hold: trusted peer binding (`SO_PEERCRED` -> broker table -> logical UID; messages never carry a UID; unknown alias denied); logical/backend/storage UIDs unchanged and logical-UID keyed; the full supported range preserved; alias never equal to any logical, base-image, 19001, 20000 or 65534 UID; table persisted root-owned with atomic replace and carried whole in the bundle (schema change D2); missing/corrupt table refuses start (78). Open: whether any front code assumes `getuid()` equals the logical UID (ASSUMPTION: only the broker lookup uses it).

## 4. Bounds: conditional role equation, not numeric acceptance
### 4.1 No `1+K_CONN*6` acceptance
An earlier draft used `1+K_CONN*6 <= 224`. That is withdrawn: a multiplexed connection can have more than six tasks, and unadmitted/refused channels and overlap during teardown exist independently of the 32 admitted-relay cap. No 224 figure is adopted.

### 4.2 Conditional equation (roles ASSUMED for stock `sshd -i`; unverified on the packaged version)
Pod counted tasks at any instant:

`T = T_ctl + Σ_connections T_conn + Σ_channels T_chan + T_adm + T_ref + T_ret`

| Population | Contents (ASSUMPTION) | Enforcement point today / needed |
|---|---|---|
| T_ctl | broker, supervised helpers | single process; fixed; enumerate when measured (BLOCKED numeric) |
| connections | sshd [priv] monitor, privsep child (pre-auth), session process, per connection | needed: broker `K_CONN` slot at accept (not implemented); `MaxStartups` covers pre-auth only |
| channels | `sh` + `hoss-front` per session channel, **including refused/unadmitted channels** | bounded only by sshd `MaxSessions` per connection (documentation, not package-version proof); no broker enforcement until a relay request arrives |
| admitted relays | `ssh` transport (uid 19001), ≤4 per logical UID, ≤8 identities = 32 | broker `Admission` (exists) |
| refusing | channels whose relay request is being refused, still holding tasks until they exit | **no enforcement point: BLOCKED** |
| retiring | connections/channels in TEARDOWN/CANCEL not yet reaped; overlap with new connections | depends on D3: **BLOCKED** |

Every population needs an actual enforcement point or is BLOCKED; a model of constants is not enforcement. The per-population task counts and the resulting `K_CONN` are BLOCKED until the roles are measured (section 7) and D3 is decided. The 32 spare tasks (`FRONT_PIDS_HEADROOM`) are not available to absorb unaccounted populations.

### 4.3 Fifth-session scope (do not promise broker exit 75 where ForceCommand never runs)
Two distinct cases:
- A fifth **relay request** by one UID on an otherwise permitted channel (new or existing connection that reaches ForceCommand and `hoss-front`): the broker refuses it with exit 75.
- A fifth **channel on one connection** beyond sshd `MaxSessions 4`: refused by sshd itself, before ForceCommand starts; the broker is never asked and no 75 exists. Lead-retrieved source on 2026-12-24: <https://man.openbsd.org/sshd_config#MaxSessions>. Generic documentation is not proof of the packaged version's behaviour.

Across separate connections, a fifth connection has already authenticated and created tasks before its relay is refused; those tasks are counted against the pod and must be inside the connection budget.

### 4.4 Supported-load vs adversarial fairness (separate, no silent weaker contract)
- Supported load (claimed only after section 7 evidence): ≤4 relays per identity, ≤8 identities, benign sessions; none refused for lack of tasks.
- Adversarial fairness is **not claimed**. A per-UID connection cap is impossible pre-auth, so one authenticated operator could consume global connection slots; damage is bounded only by whatever `K_CONN` enforcement, the per-UID relay cap, the pod pids limit and fail-closed restart provide. Any weaker-than-contract behaviour must be an explicit lead decision, not implied.

## 5. What `RLIMIT_NPROC` is and is not
Lead-retrieved on 2026-12-24 (cited from the dispatch, not fetched by the author): <https://man7.org/linux/man-pages/man2/setuid.2.html> and <https://man7.org/linux/man-pages/man2/execve.2.html>. Per those pages as reported: `setuid` failing with `EAGAIN` because of `RLIMIT_NPROC` is **historical (before Linux 3.1)**; modern kernels instead may defer the check to `execve`, where `EAGAIN` is described separately. So the earlier draft's claim that the privsep `setuid` fails cleanly or not is withdrawn: on modern kernels the failure, if any, may surface at a later `execve` of an operator-UID process. Whether and where this happens on the actual Flatcar kernel and OpenSSH code path is **UNVERIFIED**.

`RLIMIT_NPROC` is a per-real-UID task-count limit; it is not per-identity connection admission, relay admission or channel admission, and must never be described as one. Processes with CAP_SYS_RESOURCE/CAP_SYS_ADMIN may be exempt (UNVERIFIED; the source assumes uid 0 exempt, `hoss_broker.py:63`). Arithmetic like `64+12+4` is a budget, not a mechanism.

## 6. Provenance (historical, partial)
- Base `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` is digest-pinned.
- `Containerfile.front:7`: `RUN apk add --no-cache python3 openssh-server openssh-client` is unversioned; packages are **not individually pinned** (also `JUMPBOX-ARCHITECTURE-CHECKPOINT.md:169`, `JUMPBOX.md:67`). No package manifest is committed at 2bb.
- Lead offline inspection (this dispatch; no image executed, no rebuild, no filesystem extraction) of the previously accepted archive from historical build 51289503816 / artifact 17643972743, source `96f3e84de7bff4f0c06abef7368935e69109463d`: archive SHA256 `23bc23db884925a2ec50c6bb769e9e2dd63fae8a7f53cbd7a89fdd6e1504499d`, 65,118,208 bytes. Archive and referenced layer SHA256 verified. Final `lib/apk/db/installed` read in memory from the front image: front config `5497a45e21c68bf7018daf4a5e61e3abcd1b4a8e8e074017d7a67a365d3a0be4`; db layer `566734d03af273d5d087e191f0cc6731d9cd19922f489a67e21623543bc5b650`; db SHA256 `40ff05e3748446a6f67d5b4d4506f7f44594f24e39b5e679109541ed503d13d8`. Recorded: openssh-server / openssh-client-common / openssh-client-default / openssh-server-common / openssh-keygen `10.6_p2-r0` (apk build commit `d482fb5012fb18484a979acbfe68dec5013fbed1`), python3 `3.14.11-r0` (build commit `30e4c1c626052d2b05c8db4e5f6b56cb00a5bcd3`), x86_64. Lead local record: `image-build-96f3e84/lead-package-provenance.json`.
- **This is HISTORICAL archive evidence only.** It does not establish the packages, source behaviour, limits or runtime of the 2bb or any current changed image. Unversioned `apk` additions remain unpinned; no package upgrade is proposed. A current build manifest and the source of the version actually shipped remain missing.

## 7. Future private measurement plan (not executed; no authorization to run)
In a lead-run, private, instrumented diagnostic only; no public diagnostic endpoint, no credentials, no cross-user `/proc` walk, no saturation/fork-storm, no current execution:
- Measure **soft and hard `RLIMIT_NPROC` and soft and hard `RLIMIT_NOFILE`** (a) in the actual admitted frontend client context (`hoss-front` under an authenticated session) and (b) in the broker-owned transport (`ssh`, uid 19001) context, plus (c) a backend self-report from inside the identity's own session. Values inherited by an unrelated `docker exec` or by a root listener are **not** accepted as admitted-worker measurements.
- Record per-role task counts for one benign session, one 4-channel connection, and the refused-channel case, to replace the BLOCKED entries in 4.2.
- Keep original and test-instrumented artifacts separate: SHA256 of each changed file and image tar; claims for production cover only the original hashes; instrumented results are labelled as such.
- Positive own-workload acceptance later: 8 identities × 4 benign short sessions, none refused, slot counts and baseline task count return to start.

## 8. Synthetic tests proposed (no forks, no load)
State-machine transitions incl. fork failure and double release; release-before-reap rejected; slot retained while a simulated descendant lives, GRACE expiry stubs fail-closed; no-channel, mux, relay-5 vs channel-5 distinction, pending cap/timeout; role-equation accounting over distributions of 8 identities × 4 relays with refusing/retiring populations separately; if D4 is ever adopted: alias injectivity, collision, exhaustion distinct from corruption, never-reuse, trusted binding, unknown alias denied.

## 9. Decision table
| ID | Decision | Position |
|---|---|---|
| D1 | Lower supported logical UID range | BLOCKED; no approved reduction |
| D2 | `alias_uid` in bundle schema | only if D4 adopted |
| D3 | Slot release (a) structural / (b) restart-only / (c) leak-consumes | BLOCKED |
| D4 | Distinct front UIDs | BLOCKED; no alias reuse; lifetime exhaustion unresolved |
| D5 | Numeric pod bound / `K_CONN` | BLOCKED until measurements and D3 |
| D6 | Per-UID adversarial fairness | not claimed |
| D8 | Idle deadline for channel-less connections | value BLOCKED |
| D9 | Front package pinning / manifest | record manifest first |

## 10. Rollback
Delete this file. Nothing is implemented; frontend replicas stay 0 and topology stays uninstalled; the legacy single-pod jumpbox and releases/tags are untouched.

## 11. Unresolved facts
1. Packaged OpenSSH/Python versions for the current image and the post-auth sshd process structure. 2. Whether `sshd -i` guarantees session-child exit before it exits. 3. Whether any safe complete per-connection teardown exists beyond restart. 4. UIDs used by other pods on the node. 5. Where `RLIMIT_NPROC` failure surfaces (execve vs setuid) on the actual kernel/OpenSSH path. 6. Package-version sshd behaviour for `MaxSessions`.
