# RootVodka

The stronger, definitely alcoholic version of RootBeer.

**We tested RootBeer on a phone rooted with Magisk 30.7. Not one of its 11 checks fired.** So we're building a root detection library for today's Android.

APatch and KernelSU got past RootBeer too: its `isRooted()` returned `false` on all five of our rooted phones. If your app relies on it, rooted users walk straight past your check, and your logs say everything is fine.

RootVodka keeps only the checks that caught root on our phones. Each one comes with the test that measured it. It is not a library yet: this repo holds the checks, the test app ([`probe/`](probe/)), why each RootBeer check misses ([`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md)), and all 88 checks we tested, with their results on every phone ([`RESULTS.md`](RESULTS.md)).

## What RootVodka checks

Every check runs inside an ordinary app with no permissions. ✅ means it caught root. None of them fired on our two stock phones.

| Check | What it reads | Magisk | APatch | KernelSU | KernelSU + susfs (Pixel 7a) | KernelSU + susfs (Nothing 2a) |
|---|---|---|---|---|---|---|
| Root types in SELinux | Whether the phone's security policy knows a type only root tools add (`magisk`, `ksu`, `apatch`...) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Rules stock Android forbids | Whether the policy allows what stock Android forbids, such as `system_server` running code it wrote into memory | ✅ | ✅ | ✅ | ✅ | ✅ |
| Permissive root process | Whether the root tool's process type is *permissive*: SELinux logs what it does but never blocks it | ✅ | ✅ | ✅ | ✅ | ✅ |
| Label write test | The root types again, written to the process's own label file: the kernel answers known and unknown types with different errors | ✅ | ✅ | ✅ | ✅ | ✅ |
| Policy reloaded | Whether the policy was loaded again after boot. Stock Android loads it once. Magisk patches it before that first load | ❌ | ✅ | ✅ | ✅ | ✅ |
| Hardware key attestation | The certificate the phone's secure chip signs: is the bootloader locked, did the boot verify | ✅ | ✅ | ✅ | ✅ | ❌ |
| Zero boot key | The boot key inside that certificate. A real chip reports all zeros once the bootloader is unlocked | ✅ | ✅ | ✅ | ✅ | ❌ |
| Boot properties | `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, `ro.boot.vbmeta.device_state` | ✅ | ✅ | ✅ | ✅ | ❌ |
| Network list answered | The kernel's list of network interfaces. Android 13+ refuses it to apps, but our KernelSU phones answered (why is unverified) | ❌ | – | ✅ | ✅ | ✅ |
| Root manager app | 8 manager apps (Magisk, KernelSU, APatch...), listed in the manifest's `<queries>` | ✅ | ✅ | ✅ | ❌ | ❌ |
| Magisk traces | Magisk, APatch and KernelSU entries in the app's mount table, plus 3 Magisk files | ✅ | ❌ | ❌ | ❌ | ❌ |
| Chip vs properties | The properties say "locked" while the chip says "unlocked". It is built for tools that fake the properties but not the chip. None of our phones ran one, so it never fired | | | | | |

– The APatch phone runs Android 12, which may still answer the network list, so its answer doesn't count.

**The five SELinux checks run in the app's own *app zygote*.** That's a helper process any app can start from Android 10, by declaring it in the manifest (`android:zygotePreloadName` plus a service with `android:useAppZygote="true"`). It is the only app process the kernel lets ask questions about its security policy (SELinux). The app's main process gets "permission denied". Root tools must add their own types and rules to that policy to work, and hiding files, mounts or properties doesn't remove them.

## What we haven't tested yet

- **Hiding tools.** On three rooted phones, most hiding modules were turned off during our tests: TEESimulator, Zygisk, Shamiko, Play Integrity Fix. The checks have not faced them yet.
- **Magisk hiding.** Magisk's DenyList and Shamiko were not set up for the test app.
- **Other brands.** Our stock phones are two Pixels. A phone maker's own security policy could trip the SELinux checks or the reload counter. They aren't proven free of false alarms until stock Samsung, Xiaomi and other phones pass.

## Checks we didn't add

| Check | Why not |
|---|---|
| RootBeer's 11 checks | None of them found anything on any rooted phone. Details in [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md). |
| Firmware hint (`test-keys`, `ro.debuggable=1`, `ro.secure=0`) | Never fired. Android 14+ hides 2 of the 3 values from apps, and a custom build isn't root. |
| KernelSU `prctl` probe | It asks the kernel a question only old KernelSU versions answer. It caught nothing, including KernelSU 3.3.1. |
| Property file dates | Fired on 4 of 5 rooted phones, but we don't know why. It depends on the phone's clock at boot, so other brands' stock phones may trip it. |
| Kernel version markers (`dirty`, a 1970 build date) | Fired on one phone. A custom kernel isn't root. |
| `faccessat` vs `fchownat` timing | Fired on APatch only, and on a stock phone in 1 of 3 rounds. |
| Root words in property names | False alarm on the Nothing 2a: `MtkSubCtrl` contains "ksu". |
| SELinux questions from the main or an isolated process | Android refuses them on all 7 phones. Only the app zygote may ask. |
| 46 more | They never fired, only repeated what Magisk traces already catch, or Android blocks them for apps. Each one, with its result on every phone, is in [`RESULTS.md`](RESULTS.md). |

## Next

Ship RootVodka as an Android library.

## Run the probe

You need the Android SDK (build-tools 36.0.0 and platform android-36), JDK 17, `zip`, and a phone with USB debugging on.

```sh
ANDROID_SDK_ROOT=/path/to/sdk probe/build.sh
adb install -r probe/build/rvprobe.apk
adb logcat -c
adb shell am start -n com.rootvodka.probe/.Probe
sleep 10
adb logcat -d -s RV:I
adb uninstall com.rootvodka.probe
```

Each log line reads `check|result|detail`, and the last one is `done|OK|`. Lines starting with `rb_` are RootBeer's checks. The SELinux checks need Android 10 or later. To measure RootBeer as it ships, without `<queries>`, build with `QUERIES=0`.

## License

Apache-2.0. The probe includes RootBeer's check lists, to measure them exactly. See [NOTICE](NOTICE).

Made by the team behind [IntaktoFT](https://github.com/IntaktoFT/IntaktoFT), a free Android library that tells your app when its files were changed or its code is being hooked.
