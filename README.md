# ghostlock-z3s - GhostLock (CVE-2026-43499) on the Samsung Galaxy S20 Ultra SM-G988B (Exynos 990)

Temporary-root port of GhostLock (CVE-2026-43499) for the **Exynos Galaxy S20 Ultra
(SM-G988B, codename z3s) with a locked bootloader**, on firmware **`G988BXXSNHYB1`**
(Android 13 / One UI 5.1, SPL 2025-03-01) and kernel **`4.19.87-27102101`**.

Memory-only: nothing is flashed, dm-verity stays intact, the bootloader stays locked and the
Knox warranty bit stays `0`. Root is gone after a reboot.

## Status

| Item | Value |
| --- | --- |
| Device | SM-G988B (z3s), Exynos 990 |
| Firmware | `G988BXXSNHYB1` (Android 13, One UI 5.1, SPL 2025-03-01) |
| Kernel | `4.19.87-27102101` (clang 8.0.8), arm64 VA39, 4K pages |
| Result | `uid=0(root)` via init (context `u:r:qti_init_shell:s0`) |
| Reproducibility | 2/2 consecutive clean runs on device (2026-12-24), diag31 build (preload sha256 `72deacc1...`); this source is the same chain plus later diagnostic stages |
| Persistence | none (memory only, reboot clears it) |
| Knox / warranty bit | untouched (`ro.boot.warranty_bit = 0`) |
| Bootloader | stays locked (`ro.boot.flash.locked = 1`) |

## Target files

- `src/targets/z3s-4.19.87/target.h` - all offsets for this exact build (confidence tags
  `[A]`-`[D]` in the file header).
- `docs/z3s_config.txt` - `/proc/config.gz` from the device.
- `docs/pahole-z3s/` - `pahole` dumps of the structs used (built from the z3s 4.19.87 source
  with the exact device config).
- `prebuilt/z3s-4.19.87/preload.so` - prebuilt payload, sha256
  `34c170c52edae2bad3292f55a5b8cab7c9a38b4200fa8ba4ad88d16fad345e6d`.

## Build

Requires the Android NDK (r27 used):

```sh
export NDK_ROOT=$HOME/ndk/android-ndk-r27c
make PROJECT=z3s-4.19.87 NDK_TOOLCHAIN=$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64
# -> build/z3s-4.19.87/bin/preload.so
```

## Run

```sh
adb push prebuilt/z3s-4.19.87/preload.so /data/local/tmp/preload.so
adb shell chmod 644 /data/local/tmp/preload.so
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so id'
# expect: uid=0(root) ...
```

`scripts/root-z3s.sh <serial> <preload.so>` retries across the automatic reboot that a failed
attempt can trigger (`CONFIG_PANIC_ON_OOPS=y`).

## How it works (z3s notes)

1. GhostLock (CVE-2026-43499): futex PI requeue rollback leaves a dangling `pi_blocked_on`
   (`remove_waiter()` uses `current` instead of `waiter::task`). The dead on-stack
   `rt_mutex_waiter` is re-occupied with `pselect` fd_set words; a `sched_setattr` consumer
   drives the PI chain walk into the forged node and produces a controlled kernel write.
2. Address space: arm64 VA39, `PAGE_OFFSET = 0xffffffc000000000`, kernel image links at
   `0xffffff8008080000`. KASLR slide is measured from EL0 with the prefetch TLB-timing oracle
   (`tools/prefetch_probe.c`); `memstart_addr = 0x80000000`.
3. Kernel R/W: pipe-buffer physical read/write primitive (the pipe.c path from the 4.19
   port kit).
4. SELinux: this kernel is built with `CONFIG_ALWAYS_ENFORCE=y` - `sel_write_enforce()` always
   writes 1 and the `avc_has_perm` result is ignored, so `setenforce 0` is a no-op (confirmed
   by disassembly). Bypass used here: set `policydb.allow_unknown` and zero
   `map.mapping[tclass].perms[]` so `map_decision()` returns all-allow; then force an
   `avc_ss_reset` (the enforce-write path still calls it) to flush cached denials.
5. DEFEX: `call_usermodehelper_exec` for arbitrary paths is denied (`[DEFEX] UMH Exec Denied`).
   `/vendor/bin/sh` is in the DEFEX safeplace list, and PID 1 is exempt from
   `task_defex_enforce()`. The init shellcode does `clone(SIGCHLD)` +
   `execve("/vendor/bin/sh", "-c", ...)`, which lands in `qti_init_shell` with uid 0.
6. RKP: `rkp_restrict_fork()` only drops non-root `cred->type`; `init_cred.type = 0`, no drop.
7. The 106-byte shellcode is written into init's libselinux VMA (page cache) and triggered with
   `setprop ctl.start <svc>`; the write to `/sys/fs/selinux/enforce` in the same shellcode
   performs the `avc_ss_reset` that flushes the AVC cache.

## Limitations

- **Firmware-specific.** Offsets and stack geometry are for `G988BXXSNHYB1` /
  `4.19.87-27102101` only. Any other build needs a new `target.h`.
- No KernelSU: `ksud late-load` embeds only GKI `kernelsu.ko` modules
  (`android12-5.10` ... `android16-6.12`); KernelSU dropped non-GKI support after v0.9.5, and
  late-load is LKM/GKI only. Root here is a uid-0 shell plus the embedded `su` daemon.
- A failed attempt can panic and reboot (`CONFIG_PANIC_ON_OOPS=y`); rerun after boot.
- Nothing persists; root lives in RAM only.

## Provenance

- Symbol offsets from the device `boot.img` kallsyms (`vmlinux-to-elf`, 122,945 symbols) and
  the `.rela.dyn` relocation table.
- Struct offsets from `pahole` on a build of the z3s 4.19.87 source with the device `.config`
  (KSU/SUSFS off, `KDP_NS=n`, RKP CFP instrumentation disabled).
- `[C]` = 4.19 upstream definition; `[D]` = runtime-tunable.
- Validated: `pi_lock` 0x92c / `pi_blocked_on` 0x950 match `remove_waiter` disassembly;
  prefetch oracle 30/35 slots hot at link (slide 0); `ASHMEM_NAME_PREFIX_LEN` 11 from
  `set_name` disassembly.

## Credits

- CVE-2026-43499 (GhostLock) - the futex PI use-after-free and its public analyses/ports
  (JoinChang/ghostlock-oneplus, woshimaniubi8/CVE-2026-43499-root-KernelSU and others in the
  `awesome-temporary-root` list).
- Base port kit: [thedavidweng/ghostlock-z3q](https://github.com/thedavidweng/ghostlock-z3q)
  (S20 Ultra Snapdragon z3q, 4.19.113, non-BTF) - Apache-2.0; this repo adapts it to the
  Exynos z3s (4.19.87).

## License

Apache-2.0 - see [LICENSE](LICENSE).

For research and for devices you own. Use only where you are authorised.
