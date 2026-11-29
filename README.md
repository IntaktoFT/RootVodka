# RootVodka

The stronger, definitely alcoholic version of RootBeer.

**RootBeer no longer detects root on modern Android.** We ran its exact checks on five rooted phones, and `isRooted()` returned `false` on every one. If your app relies on it, rooted users walk straight past your check, and your logs say everything is fine.

RootVodka keeps what still works against today's root tools (Magisk, KernelSU, APatch), drops what doesn't, and publishes the test behind every decision.

## Root checks that run only on the phone can be faked

RootBeer looks for files, apps and settings. In our tests, today's root tools left none of the three where an ordinary app can see them. The answer you can trust is one that the phone's secure hardware signs and your server checks. RootVodka is built around that answer.

## RootVodka is not a library yet

Today this repo holds:

- [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md): every RootBeer check, what it found on 7 phones, and why RootVodka keeps or drops it.
- [`probe/`](probe/): the test app that produced those results. It runs RootBeer's exact checks next to RootVodka's candidates and logs what each one saw.

Next:

1. Check the hardware attestation certificate on the server: its signature chain up to Google's root, and Google's list of revoked keys. That is what catches TrickyStore, the tool that faked a clean answer on one of our rooted phones.
2. Fix the mount check's false alarm on Nothing OS.
3. Ship it as an Android library.

## RootVodka keeps none of RootBeer's checks as a root check

| Check | RootVodka |
|---|---|
| Lists of root apps, "dangerous" apps and cloaking apps | Drop |
| `su`, `magisk` and `busybox` files (Java and C), `which su` | Drop |
| `/system` mounted read-write | Drop |
| `test-keys`, `ro.debuggable`, `ro.secure` | Keep as a "non-production firmware" hint, never as root |
| *New:* hardware key attestation, checked on your server | The main root verdict |
| *New:* Magisk traces in the app's mount table | Ships after the false-alarm fix |

The evidence for each line is in [`WHY_NOT_ROOTBEER.md`](WHY_NOT_ROOTBEER.md).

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

Each log line reads `check|result|detail`. Lines starting with `rb_` are RootBeer's checks.

The probe asks for no permissions and declares no `<queries>`, so it sees exactly what an ordinary app sees.

## License

Apache-2.0. The probe copies RootBeer's check lists to measure them exactly. See [NOTICE](NOTICE).

Made by the team behind [IntaktoFT](https://github.com/IntaktoFT/IntaktoFT), a free Android library that tells your app when its files were changed or its code is being hooked.
