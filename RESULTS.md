# Every check we tested, on every phone

We tested 88 root checks on 7 phones, 2 stock and 5 rooted, from an ordinary app with no permissions. This file lists each one with its result on each phone. [`README.md`](README.md) says which ones RootVodka keeps and why.

- **RootVodka's and RootBeer's checks** ran in the probe in this repo ([`probe/`](probe/)), on 2026-12-01.
- **The other candidates** came from public research on root detection: forums, blogs, open-source detector apps. They ran in a separate lab build on 2026-11-29. The lab build is not in this repo.

## Phones

| Short | Phone | Android | Root | Hiding tools during the tests |
|---|---|---|---|---|
| P6 | Pixel 6 | 16 | none | |
| 7a-S | Pixel 7a | 17 | none | |
| 6Pro | Pixel 6 Pro | 16 | Magisk 30.7 | unknown |
| 3a | Pixel 3a | 12 | APatch | most modules off |
| 6a | Pixel 6a | 17 | KernelSU 3.3.1 | ReZygisk and Zygisk Vector on |
| 7a-R | Pixel 7a | 16 | KernelSU + susfs | most modules off |
| NP2a | Nothing Phone (2a) | 16 | KernelSU + susfs | most modules off |

"Most modules off" means TEESimulator, the Zygisk modules, Shamiko and Play Integrity Fix were installed but turned off. So these results show root plus susfs, not the full hiding stack. The checks aimed at hiding tools (most of the attestation and property rows) stayed quiet on stock phones, but never met an active hiding tool.

## How to read the tables

- **Y** caught root. **·** stayed silent. **B** Android refused the read ("permission denied", EACCES). **N** not run. Other cells show the measured value.
- **Process** is where the check ran. All four kinds are processes any app can start, with no permission:
  - *main*: the app's normal process.
  - *isolated*: a service declared with `android:isolatedProcess="true"`.
  - *app zygote*: the app's own pre-loader (Android 10+), declared with `android:zygotePreloadName` plus a service with `android:useAppZygote="true"`. It is the only one of the four the kernel lets ask questions about its security policy (SELinux).
  - *zygote child*: an isolated service started from the app zygote.

## RootVodka's checks (library, through the probe, 2026-12-01)

| Check (log name) | Reads | Process | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a |
|---|---|---|---|---|---|---|---|---|---|
| Root types in SELinux (`selinux_root_types`) | Whether the policy knows 11 types only root tools add | app zygote | · | · | Y magisk, magisk_file, magisk_log_file | Y magisk, magisk_file | Y ksu, ksu_file, xposed_data | Y ksu_file | Y ksu_file |
| Label write test (`selinux_label_write`) | The same types, written to a thread's own label file | app zygote | · | · | Y | Y | Y | Y | Y |
| Rules stock Android never grants (`selinux_root_rules`) | 7 rules, such as an app calling a root process or `su` writing system files | app zygote | · | · | Y 2 rules | Y 2 rules | Y 2 rules | Y 3 rules | Y 3 rules |
| Permissive root process (`selinux_permissive_root`) | Whether the `magisk`, `ksu` or `apatch` process type is permissive | app zygote | · | · | Y magisk | Y magisk | Y ksu | · | · |
| Magisk traces (`magisk_traces`) | Mount table entries and 3 Magisk files | main | · | · | Y | · | · | · | · |

The two KernelSU + susfs phones expose only `ksu_file` and 3 rules for the `su` type that no Android build grants: `su` writing system files, `su` holding `sys_admin`, and `su` loading a new policy.

On 2026-12-13 we removed two `su` questions that Android's own userdebug builds answer "yes" (next table). We reran the NP2a after the change, and it matched the cells above. The 7a-R was not rerun: its cells are the 2026-12-01 logs minus those two questions. After the change, all 5 checks stayed silent on Google's Android 13, 14 and 15 userdebug emulator images, and the 3a stayed caught by all 4 SELinux checks.

## Stock phones of other brands (library 0.1.1, Firebase Test Lab, 2026-12-14)

All 5 checks answered CLEAN, none answered UNKNOWN, and the app never crashed on: Galaxy S25 Ultra (Android 16), Xiaomi 14 (15), motorola edge 40 (14), realme C53 (15), Galaxy S9 (10), Sony SO-41A (12) and Pixel 11 (17). The lab phones are stock, so these runs test false alarms only.

## Checks we dropped from RootVodka

The first seven ran in an earlier probe version (commit `8a92de7`) on 2026-12-01, the firmware hint in the lab build on 2026-11-29, the `prctl` probe in a test harness on 2026-11-29, and the two `su` rows in the library 0.1.0 on 2026-12-01 and on emulators on 2026-12-13.

| Check | Reads | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a | Why dropped |
|---|---|---|---|---|---|---|---|---|---|
| Hardware key attestation | The chip-signed certificate: bootloader locked, boot verified | · | · | Y | Y | Y | Y | · | Shows an unlocked bootloader, not root |
| Zero boot key | The boot key in that certificate is all zeros | · | · | Y | Y | Y | Y | · | Same |
| Boot properties | `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, `ro.boot.vbmeta.device_state` | · | · | Y | Y | Y | Y | · | Same |
| Chip vs properties | Properties say locked, chip says unlocked | · | · | · | · | · | · | · | Shows a faked bootloader state, not root |
| Root manager app | 8 manager apps, via `<queries>` | · | · | Y | Y | Y | · | · | The app can be installed without root |
| Network list answered | The kernel's network interface list (netlink `RTM_GETLINK`), refused to apps on Android 13+ | · refused | · refused | · refused | answered (Android 12) | Y 49 messages | Y 47 messages | Y 37 messages | Why rooted phones answer is unknown, so it doesn't prove root |
| Policy reloaded | How often the policy was loaded again after boot | · 0 | · 0 | · 0 | Y 4 | Y 29 | Y 29 | Y 2 | A phone maker could reload it too |
| Firmware hint | `test-keys`, `ro.debuggable=1`, `ro.secure=0` | · | · | · | · | · | · | · | A custom build isn't root. Never fired; Android 14+ hides 2 of the 3 values |
| KernelSU `prctl` probe | Asks the kernel a question old KernelSU versions answer | N | N | · | · | · | N | · | Caught nothing, including KernelSU 3.3.1 |
| App may call `su` | SELinux rule: `untrusted_app` may make binder calls to `su` | · | · | · | · | · | Y | Y | Android's userdebug builds (used for `adb root`) grant it. It fired on Google's Android 14 userdebug emulator image, with nothing rooted |
| `su` is permissive | The `su` process type is permissive | · | · | · | · | · | Y | Y | Same: it fired on the same image |

On the Nothing 2a, the chip itself reports a locked, verified boot, and the boot properties agree.

## RootBeer's checks (probe, as RootBeer ships, without `<queries>`, 2026-12-01)

All 11 stayed silent on all 7 phones, and so did `isRooted()`. With `<queries>` added to the app (commit `8a92de7`), check 1 and `isRooted()` catch Magisk, because its manager app is not hidden on that phone. Why each check misses: [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md).

| Check | Reads | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a |
|---|---|---|---|---|---|---|---|---|
| `detectRootManagementApps` | 12 root apps | · | · | · | · | · | · | · |
| `detectPotentiallyDangerousApps` | 27 apps | · | · | · | · | · | · | · |
| `detectRootCloakingApps` | 9 hiding apps | · | · | · | · | · | · | · |
| `checkForSuBinary` | `su` in 15 folders and `PATH` | · | · | · | · | · | · | · |
| `checkForMagiskBinary` | `magisk` file | · | · | · | · | · | · | · |
| `checkForBusyBoxBinary` | `busybox` file | · | · | · | · | · | · | · |
| `detectTestKeys` | `ro.build.tags` | · | · | · | · | · | · | · |
| `checkForDangerousProps` | `ro.debuggable`, `ro.secure` | · | · | · | · | · | · | · |
| `checkForRWPaths` | system folders mounted read-write | · | · | · | · | · | · | · |
| `checkSuExists` | `which su` | · | · | · | · | · | · | · |
| `checkForRootNative` | the `su` search, in C | · | · | · | · | · | · | · |

## Candidates we tested and didn't add (lab build, 2026-11-29)

The lab build also ran copies of the checks above. They gave the same results as the probe.

### Hardware key attestation

| # | Check | Reads | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a | Why not added |
|---|---|---|---|---|---|---|---|---|---|---|
| A3 | Chain shape | Certificate chain length, key provisioning type, signatures | remote | remote | factory | factory | remote | remote | remote | Information only, not a root signal |
| A4 | Boot hash vs property | Attested boot hash vs `ro.boot.vbmeta.digest` | · | · | · | · | · | · | · | Equal on all 7 |
| A5 | Challenge echo | The certificate carries our 32 random bytes | · | · | · | · | · | · | · | Never fired |
| A6 | App ID | Package name and signing key in the certificate | · | · | · | · | · | · | · | Never fired |
| A7 | Patch levels | Attested patch levels and OS version vs the phone's | · | · | · | · | · | · | · | Never fired |
| A8 | Device identity | Attested brand, device, product, maker, model vs the phone's | · | · | · | · | · | · | · | Never fired |
| A9 | Key signature | Sign with the key, verify with the certificate | · | · | · | · | · | · | · | Never fired |
| A10 | Oversized challenge | A 129-byte challenge must be rejected | · | · | · | · | · | · | · | Rejected on all 7 |
| A11 | Key lifecycle | A deleted key is gone, a new key differs | · | · | · | · | · | · | · | Never fired |
| A12 | StrongBox | A StrongBox key reports StrongBox | · | · | · | · | · | · | N (no StrongBox) | Never fired |
| A13 | Attest key | Certificate signed by the app's own attest key | · | · | · | N (no feature) | · | · | · | Never fired |
| A14 | Key read timing | Time to read an attested key vs a plain one (ratio) | 1.87 | 1.86 | 1.65 | 1.38 | 1.58 | 1.83 | 1.34 | No pattern |
| A15 | AES round trip | Encrypt and decrypt with a keystore AES key | · | · | · | · | · | · | · | Never fired |

### System properties

| # | Check | Reads | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a | Why not added |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | Four read paths | 23 properties read 4 ways, compared | · | · | · | · | · | · | · | Never fired |
| P2 | Change counter | A rewritten read-only property bumps its serial | · | · | · | · | · | · | · | Never fired |
| P3 | Root words in names | "magisk", "ksu"... in property names and values | · | · | · | · | · | · | Y | False alarm: `MtkSubCtrl` contains "ksu" |
| P4 | Property file dates | Change time of `/dev/__properties__/u:object_r:bootloader_prop:s0` vs boot time | · 1970 | · 1970 | Y +1 s | · 1970 | Y +53 s | Y +1 s | Y +2 s | Cause unverified. Stock Pixels show 1970 because the clock isn't set yet; other brands may not |
| P5 | Raw boot parameters | `/proc/cmdline`, `/proc/bootconfig` | B | B | B | B | B | B | B | Blocked |
| P6 | DRM level | Widevine security level L1 | · | · | · | · | · | · | · | Pixels keep L1 when unlocked |

### Kernel and files

| # | Check | Reads | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a | Why not added |
|---|---|---|---|---|---|---|---|---|---|---|
| K1 | Kernel identity | Kernel version from libc, raw syscall and Java, compared | · | · | · | · | · | · | · | Never fired (`/proc/version` is blocked) |
| K2 | Kernel version markers | "dirty", a 1970 build date, "ksu" in the version | · | · | · | · | · | Y | · | Fired once. A custom kernel isn't root |
| K3 | libc vs raw syscall | 25 file paths checked both ways | · | · | · | · | · | · | · | Never fired |
| K4 | `/debug_ramdisk/su` | That file exists | · | · | Y | · | · | · | · | Magisk only, already caught by Magisk traces |
| K5 | Root folders | `/data/adb/*`, `/sbin`, `su` paths | · | · | · | · | · | · | · | Never fired (`/data/adb` exists on stock; its contents are refused) |
| K6 | Hooked libc | First 16 bytes of 19 libc functions vs the file on disk | · | · | · | · | · | · | · | Never fired (nothing hooked the app) |
| K7 | susfs side channel | A child process tries `setresuid(1000)` | · | · | · | · | · | · | · | Never fired |
| K8 | KernelPatch call | The APatch kernel call through syscall 45 | · | · | · | · | · | · | · | Silent, even on APatch |
| K9 | Syscall timing | `faccessat` vs `fchownat` speed, 3 rounds | · | · | · | Y | · | · | · | Noisy: the stock Pixel 6 crossed the line in 1 of 3 rounds |
| K12 | Mount ID gaps | Largest gap between mount IDs | 338 | 6385 | 0 | 16 | 4769 | 0 | 1120 | Noise |
| K13 | Root libraries in memory | `/proc/self/maps` | · | · | · | · | · | · | · | Never fired |
| K14 | Open files | `/proc/self/fd` links | · | · | · | · | · | · | · | Never fired |
| K15 | `/data/local/tmp` | Its mode and owner | · | · | · | · | · | · | · | Never fired |
| K16 | Previous label | `/proc/self/attr/prev` | init | init | init | init | init | init | init | Same everywhere |
| K17 | Environment | `PATH`, `LD_PRELOAD` | · | · | · | · | · | · | · | Never fired |
| K18 | Root sockets | `/proc/net/unix` | B | B | B | B | B | B | B | Blocked |

### SELinux outside the app zygote

| # | Check | Process | All 7 phones | Why not added |
|---|---|---|---|---|
| S1–S9 | Label files (`/proc/thread-self/attr/` current, exec, fscreate, sockcreate, keycreate), policy status, context check, rule check, permissive check | main | B | Blocked |
| S10–S13 | Label files (current, exec, fscreate), policy status | isolated | B | Blocked |
| Z6–Z9 | Label files exec, fscreate, sockcreate, keycreate | app zygote | B | Blocked (only `current` answers) |
| Z10 | Policy status | zygote child | B | Blocked |

### More checks from other processes

| # | Check | Reads | Process | P6 | 7a-S | 6Pro | 3a | 6a | 7a-R | NP2a | Why not added |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Z11 | KernelSU type timing | Speed of asking for `ksu` vs an unknown type (ratio) | app zygote | 1.00 | 1.00 | 1.01 | 1.00 | 0.73 | 1.00 | 1.01 | Only one phone differs, far below the 3× line |
| I1 | Mount markers | Mount table | isolated | · | · | Y | · | · | · | · | Magisk only, same as Magisk traces |
| Z12 | Mount markers | Mount table | app zygote | · | · | Y | · | · | · | · | Same |
| Z13 | Mount markers | Mount table | zygote child | · | · | Y | · | · | · | · | Same |
| I2 | Root libraries in memory | `/proc/self/maps` | isolated | · | · | · | · | · | · | · | Never fired |
| Z14 | Root libraries in memory | `/proc/self/maps` | app zygote | · | · | · | · | · | · | · | Never fired |
| Z15 | Root libraries in memory | `/proc/self/maps` | zygote child | · | · | · | · | · | · | · | Never fired |
| M1 | Mounts, main vs isolated | Mounts only one side sees (main/isolated) | both | 8/0 | 8/0 | 8/0 | 10/0 | 8/0 | 8/0 | 10/0 | The difference is the app's own data folders, on every phone |
| M2 | Mounts, main vs zygote child | Same | both | 8/0 | 8/0 | 8/0 | 10/0 | 8/0 | 8/0 | 10/0 | Same |
| M3 | Mounts, main vs app zygote | Same | both | 8/0 | 8/0 | 8/0 | 10/0 | 8/0 | 8/0 | 10/0 | Same |

## Ideas we found but didn't test

| Idea | Why not tested |
|---|---|
| Keystore internals: reply shapes, skipped signatures, grants, metadata, oversized operations, ID attestation, key updates | Need hidden Android interfaces, or only matter against an active attestation faker |
| Keystore call timing through hooked binder calls | Only the libc hook scan (K6) was built |
| KernelSU timing probes (`prctl` timing, init hooks, file-watch timing, PTY reopen) | Experimental. One needs a runtime permission on Android 12 to 14 |
| KernelSU `reboot` magic call | Android kills an app that calls `reboot` |
| Manager app traits and other processes' traces | Apps can't see other processes' `/proc`. Two of our three KernelSU phones have no manager under a known name |
| SELinux tricks aimed at one KernelSU fork that hides its types | That fork isn't on our phones |
| SELinux table, cache and timing side channels | Experimental, not built |
| Zygisk traces (crash handler, linker namespaces, threads) | Zygisk was off on most phones |
| Kernel command line, kernel pointers, CPU identity | Command line blocked for apps. The others target virtual machines |
| Samsung warranty fuse, SOTER (Chinese phone makers' secure key service) | No such phone in our lab |
| Hooks in the app's own code (ELF headers vs memory, GOT/PLT, JNI table, ART) | Hook checks, not root checks |
| Server-side attestation, revoked-key lists, Play Integrity | Run on a server, not on the phone |
