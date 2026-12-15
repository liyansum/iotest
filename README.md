# ScalerProbe (repurposed: probe9 — iOS 27.3 root-UAF candidates on 27.0.1)

iOS 27.0.1 / iPhone 14 Pro (`iPhone15,2`, `t8120`) probe app. The previous
IOSurfaceAccelerator / LZBITMAP probes were replaced by the probe9 set that
targets the **27-only XNU fixes** shipped in iOS 27.3 (24C65):

1. **`kctl_dup`** — `PF_SYSTEM / SYSPROTO_CONTROL` legacy-setup duplicate-unit
   (`ctl_setup_kctl` 27.2 `0xfffffff00a6e60d0` 319 insn → 27.3 `0xfffffff00a71b0bc`
   360 insn, new block `0xa71b2cc..0xa71b358`).
   - 27.0.1/27.2 skip `kcb_find(kctl, unit)` after a `kctl->setup` callback
     succeeds. 27.3 rejects a second connection whose setup returns a unit that
     already has a `ctl_cb` in `kctl->kcb_head` (only for kctls with
     `bind == NULL`): it calls `kctl->disconnect(kctlref, unit, new_userdata)`,
     clears userdata and returns `EINVAL`.
   - Reachable target: `com.apple.flow-divert` (non-privileged, `CTL_FLAG_REG_SETUP`,
     no bind, in-process unit sentinel `sc_unit = 0x0FFFFFFF` → units from
     `0xFFFF`). Close/connect race on a reused unit leaves an old `ctl_cb` in
     `kcb_head` while a new connection with the same unit is accepted on 27.0.1.
   - Probe does: `net.systm.kctl.reg_list` sysctl + `CTLIOCGINFO` name→id sweep +
     id sweep 1..512 with unit `0` and `0x0FFFFFFF`; then sequential duplicate
     test (`A = connect(in_unit)` → getsockname `UA`; `B = connect(UA)`), DUP-OK
     stress, and an 8-worker flow-divert connect/hold/close race that reports
     `FD-RACE DUP-OBSERVED` when two live sockets share the same assigned unit.

2. **`vnlink2`** (secondary) — `link(D, newpath)` is the one earlier missing
   `vnode_link_lock()` path for a directory: `linkat` takes `vnode_link_lock(vp)`
   on the existing target before authorizing it (so it ends in EPERM for a
   directory but does hold `VE_LINKCHANGE`/iocount). Raced against `rmdir(D)` on
   a directory holding only `._*` orphans (`rmdir_remove_orphaned_appleDouble`
   → `vnode_suspend(D)`), together with `rename`, `unlink`, `open(O_UNIQUE)`.

3. **`kctl_info`** (safe) — read-only enumeration: `reg_list` entries (id, flags,
   name, callback VAs), `CTLIOCGINFO` name→id mapping for ~1827 candidate names,
   id sweep with unit 0 / 0x0FFFFFFF, explicit flow-divert unit checks.

4. `env`, `vnlink` (safe), `probe8` (risky; old v8 O_UNIQUE churn + id sweep) are
   kept wired but not in the default queues.

## Queues

- **Run safe queue**: `env` → `vnlink` → `kctl_info` (key `safeIndexV13`)
- **Run risky queue**: `kctl_dup` → `vnlink2` (key `riskyIndexV34`)

Before each risky probe/phase the app writes `Documents/last_case.txt`. If the
device panics, reopen the app and read it, then use **Resume risky queue**
(`riskyIndexV34` + `probes.jsonl` resume logic).

## Build (GitHub Actions, no Mac needed)

`.github/workflows/build.yml` (`macos-latest`, XcodeGen, unsigned build) runs on
push / `workflow_dispatch`; download the `ScalerProbe-ipa` artifact, sign with
your Apple ID (Sideloadly / AltStore / Xcode) and install on the iPhone 15,2
running 27.0.1 or older. `UIFileSharingEnabled` is on: Files → On My iPhone →
ScalerProbe → `probe.log`, `probes.jsonl`, `last_case.txt`.

## Log lines to look for

- `kctl_info: REG ... name="com.apple.flow-divert" ... flags=0x28[EXT,SETUP] ...`
- `kctl_info: NAME id=<X> name="com.apple.flow-divert"`
- `kctl_info: REACH id=<X> in_unit=0x0fffffff assigned=65535 name="com.apple.flow-divert"`
- `kctl_info: flow-divert connect(explicit unit=65535) -> FAIL ... errno=1`
- `kctl_dup: DUP-OK id=...` — deterministic duplicate-unit acceptance (27.0.1)
- `kctl_dup: FD-RACE DUP-OBSERVED unit=...` — close/connect race hit (27.0.1)
- panic stack in `ctl_setup_kctl` / `flow_divert_kctl_disconnect` / `kcb_find*`

Analysis notes: `E:\ios-security\_diff_work\kctl_27.3_root_analysis.md`.

Use only on a device you own, with a backup. Risky probes can panic.
