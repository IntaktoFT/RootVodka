# RootVodka

The stronger, definitely alcoholic version of RootBeer.

**RootBeer no longer detects root on modern Android.** We ran its exact checks on five rooted phones, and `isRooted()` returned `false` on every one. If your app relies on it, rooted users walk straight past your check, and your logs say everything is fine.

RootVodka keeps what still works against today's root tools (Magisk, KernelSU, APatch), drops what doesn't, and publishes the test behind every decision. It is not a library yet: this repo holds the checks, the test app that measured them ([`probe/`](probe/)), and the record of what we dropped from RootBeer ([`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md)).

## What RootVodka checks

Each check ran inside an ordinary app with no permissions. ✅ means it caught root. None of them fired on a stock phone.

| Check | What it reads | Magisk | APatch | KernelSU |
|---|---|---|---|---|
| Hardware key attestation | The certificate the phone's secure chip signs: is the bootloader locked, did the boot verify | ✅ | ✅ | ✅ |
| Zero boot key | The boot key inside that certificate. A real chip reports all zeros once the bootloader is unlocked | ✅ | ✅ | ✅ |
| Boot properties | `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, `ro.boot.vbmeta.device_state` | ✅ | ✅ | ✅ |
| Root manager app | 8 manager apps (Magisk, KernelSU, APatch...), listed in the manifest's `<queries>` | ✅ | ✅ | ✅ |
| Magisk traces | Magisk, APatch and KernelSU entries in the app's mount table, plus 3 Magisk files | ✅ | ❌ | ❌ |
| Chip vs properties | The properties say "locked" while the chip says "unlocked". Fires only when a tool fakes the properties but not the chip, which none of our phones did | | | |
| Firmware hint | `test-keys`, `ro.debuggable=1`, `ro.secure=0`. Means a non-production build, never reported as root | | | |

Phones and versions are listed in [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md#phones-2026-11-29).

## Checks we didn't add

| Check | Why not |
|---|---|
| RootBeer's 11 checks | None of them found anything on any rooted phone. Details in [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md). |
| KernelSU `prctl` probe | It asks the kernel a question only old KernelSU versions answer. It caught nothing on Magisk, APatch or KernelSU 3.3.1. |

## Next

1. **Attestation checked on your own server**, as an extra method next to Play Integrity. Play Integrity's strong verdict checks the same certificate at Google. Checking it yourself works without Google Play services on the phone, has no Google quota, and sends no data to Google. It will build on Google's [android/keyattestation](https://github.com/android/keyattestation).
2. Ship RootVodka as an Android library.

## Run the probe

You need the Android SDK (build-tools 36.0.0 and platform android-36), JDK 17, `zip`, and a phone with USB debugging on.

```sh
ANDROID_SDK_ROOT=/path/to/sdk probe/build.sh
adb install -r probe/build/rvprobe.apk
adb logcat -c
adb shell am start -W -n com.rootvodka.probe/.Probe
adb logcat -d -s RV:I
adb uninstall com.rootvodka.probe
```

Each log line reads `check|result|detail`. Lines starting with `rb_` are RootBeer's checks. To measure RootBeer as it ships, without `<queries>`, build with `QUERIES=0`.

## License

Apache-2.0. The probe includes RootBeer's check lists, to measure them exactly. See [NOTICE](NOTICE).

Made by the team behind [IntaktoFT](https://github.com/IntaktoFT/IntaktoFT), a free Android library that tells your app when its files were changed or its code is being hooked.
