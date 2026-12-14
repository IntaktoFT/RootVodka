# RootVodka

The stronger, definitely alcoholic version of RootBeer.

**We tested RootBeer on a phone rooted with Magisk 30.7. Not one of its 11 checks fired.** So we built a root detection library for today's Android.

APatch and KernelSU got past RootBeer too: its `isRooted()` returned `false` on all five of our rooted phones. If your app relies on it, rooted users walk straight past your check, and your logs say everything is fine.

RootVodka reports root only when what it found can exist only on a rooted phone. An unlocked bootloader, a custom ROM or an installed root app is not proof, so RootVodka doesn't count them. Every check comes with the test that measured it: the test app ([`probe/`](probe/)), why each RootBeer check misses ([`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md)), and all 88 checks we tested with their results on every phone ([`RESULTS.md`](RESULTS.md)).

## Use it

```kotlin
// settings.gradle.kts
dependencyResolutionManagement { repositories { maven("https://jitpack.io") } }

// app/build.gradle.kts
dependencies { implementation("com.github.IntaktoFT:RootVodka:0.1.1") }
```

```java
RootVodka.check(context, result -> {
    if (result.verdict == RootVodka.Verdict.ROOTED) {
        // Your call: flag the session, ask your server, or carry on.
    }
    for (RootVodka.Check c : result.checks) Log.i("RootVodka", c.toString());
});
```

- The answer arrives once, on the main thread, within 10 seconds (150 to 400 ms on our phones). RootVodka never throws and never closes your app.
- `ROOTED` means a check found root. `CLEAN` means every check ran and found nothing. `UNKNOWN` means a check couldn't run: before Android 10, for example.
- **Your `Application.onCreate` also runs in RootVodka's helper process.** On Android 10+, each check starts a short-lived isolated process, and Android creates your Application there too. `check()` does nothing in that process, but your other setup code runs, with no access to your app's files and no ContentProviders (the way Firebase and WorkManager usually start). If it throws there, the 4 SELinux checks answer `UNKNOWN` after 10 seconds, and each call logs a crash. To skip it there: `if (Build.VERSION.SDK_INT >= 28 && Process.isIsolated()) return;`
- **If your app declares its own `android:zygotePreloadName`**, the build stops with a manifest merge error. Keep yours with `tools:replace="android:zygotePreloadName"`, and call `new com.rootvodka.ZygoteChecks().doPreload(appInfo)` from your own `doPreload`. Without that call, the SELinux checks answer `UNKNOWN`.
- R8 and ProGuard rules ship with the library. It has no dependencies, and needs Android 5.0 (API 21) or later.

## What RootVodka checks

Every check runs inside an ordinary app with no permissions. ✅ means it caught root. None of them fired on 9 stock phones from Google, Samsung, Xiaomi, Motorola, realme and Sony, running Android 10 to 17 ([`RESULTS.md`](RESULTS.md)), or on Google's Android 13, 14 and 15 userdebug emulator images (the build type custom ROMs often use).

| Check | What it reads | Magisk | APatch | KernelSU | KernelSU + susfs (Pixel 7a) | KernelSU + susfs (Nothing 2a) |
|---|---|---|---|---|---|---|
| Root types in SELinux | Whether the phone's security policy knows a type only root tools add (`magisk`, `ksu`, `apatch`...) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Label write test | The root types again, written to a thread's own label file: the kernel answers known and unknown types with different errors | ✅ | ✅ | ✅ | ✅ | ✅ |
| Rules stock Android never grants | Whether the policy lets an app call a root process, or lets a root process write system files | ✅ | ✅ | ✅ | ✅ | ✅ |
| Permissive root process | Whether the root tool's process type is *permissive*: SELinux logs what it does but never blocks it | ✅ | ✅ | ✅ | ❌ | ❌ |
| Magisk traces | Magisk, APatch and KernelSU entries in the app's mount table, plus 3 Magisk files | ✅ | ❌ | ❌ | ❌ | ❌ |

**Why the SELinux checks prove root:** SELinux is the kernel's rulebook of which process may touch what. Magisk, APatch and KernelSU can't work without adding their own types and rules to it. Stock Android never contains them, and hiding files, mounts or properties doesn't remove them.

**Where they run:** in the app's own *app zygote*. That's a helper process any app can start from Android 10 by declaring it in the manifest (`android:zygotePreloadName` plus a service with `android:useAppZygote="true"`). The library's manifest declares both for you. The app zygote is the only app process the kernel lets ask about its rulebook. The app's main process gets "permission denied".

## What we haven't tested yet

- **Magisk hiding.** Magisk's DenyList and Shamiko were not set up for the test app. Other hiding tools did not help: on the Nothing 2a, with susfs, ReZygisk, Vector, TEESimulator-RS and Play Integrity Fix all on, RootVodka still answered ROOTED.
- **Root tools that rename their SELinux types.** Every SELinux check looks for names root tools use today (`magisk`, `ksu`, `su`...). A tool that picked new names would get past them.
- **Rooted phones from other brands.** Our rooted phones are four Pixels and one Nothing 2a. Rooted Samsung, Xiaomi and other phones are untested.
- **Rooted phones on Android 10 and 11.** Our rooted phones run Android 12 to 17. On a stock Galaxy S9 with Android 10, and on Google's Android 10 and 11 emulators, all 5 checks ran and answered `CLEAN`. On an Android 8 emulator, the SELinux checks answered `UNKNOWN`, as designed.

## Checks we didn't add

| Check | Why not |
|---|---|
| RootBeer's 11 checks | None of them found anything on any rooted phone. Details in [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md). |
| Hardware key attestation, zero boot key, boot properties, chip vs properties | They show an unlocked bootloader, not root. A developer or custom-ROM user unlocks without rooting. |
| Root manager app | The Magisk or KernelSU app can be installed on a phone that isn't rooted. |
| An app may call `su`, or `su` is permissive | Android's own userdebug builds allow both, for `adb root`. Both fired on Google's userdebug emulator image with nothing rooted. |
| Network list answered | Android 13+ refuses this list to apps, yet our KernelSU phones answered. We don't know why, so a positive doesn't prove root. |
| Policy reloaded | KernelSU and APatch load the rulebook again after boot, but a phone maker could too. |
| Firmware hint (`test-keys`, `ro.debuggable=1`, `ro.secure=0`) | A custom build isn't root. It never fired, and Android 14+ hides 2 of the 3 values from apps. |
| KernelSU `prctl` probe | It asks the kernel a question only old KernelSU versions answer. It caught nothing, including KernelSU 3.3.1. |
| Property file dates | Fired on 4 of 5 rooted phones, but we don't know why. It depends on the phone's clock at boot, so other brands' stock phones may trip it. |
| Kernel version markers (`dirty`, a 1970 build date) | Fired on one phone. A custom kernel isn't root. |
| `faccessat` vs `fchownat` timing | Fired on APatch only, and on a stock phone in 1 of 3 rounds. |
| Root words in property names | False alarm on the Nothing 2a: `MtkSubCtrl` contains "ksu". |
| SELinux questions from the main or an isolated process | Android refuses them on all 7 phones. Only the app zygote may ask. |
| 46 more | They never fired, only repeated what Magisk traces already catch, or Android blocks them for apps. Each one, with its result on every phone, is in [`RESULTS.md`](RESULTS.md). |

## Run the probe

The probe runs RootBeer's checks and the library, and prints what each one saw. You need the Android SDK (build-tools 36.0.0 and platform android-36), JDK 17, `zip`, and a phone with USB debugging on.

```sh
ANDROID_SDK_ROOT=/path/to/sdk probe/build.sh
adb install -r probe/build/rvprobe.apk
adb logcat -c
adb shell am start -n com.rootvodka.probe/.Probe
sleep 10
adb logcat -d -s RV:I
adb uninstall com.rootvodka.probe
```

Each log line reads `check|result|detail`, and the last one is `done|OK|`. Lines starting with `rb_` are RootBeer's checks. The library builds with `./gradlew :rootvodka:assembleRelease`.

## License

Apache-2.0. The probe includes RootBeer's check lists, to measure them exactly. See [NOTICE](NOTICE).

Made by the team behind [IntaktoFT](https://github.com/IntaktoFT/IntaktoFT), a free Android library that tells your app when its files were changed or its code is being hooked.
