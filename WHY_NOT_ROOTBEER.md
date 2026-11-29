# Why RootBeer no longer catches root

We copied RootBeer's checks line by line into a test app and ran it on 5 rooted phones (Magisk, APatch, KernelSU). `isRooted()` returned `false` on all five. Every check found nothing.

This file says why each check misses, and what RootVodka does instead.

## RootBeer looks for traces that modern root no longer leaves

RootBeer was built when rooting meant copying an `su` file into `/system` and installing a "superuser" app. Magisk, KernelSU and APatch are *systemless*: they leave the system partition untouched. On our phones, none of them left `su`, their own files, their app, or a writable system folder where an ordinary app could see it.

## How we tested

The checks ran inside a normal app with zero permissions, targeting Android 16 (API 36). That is the view your app gets. The copy is [`RootBeerReplica.java`](probe/java/com/rootvodka/probe/RootBeerReplica.java), taken from [scottyab/rootbeer@de7bc7b](https://github.com/scottyab/rootbeer/tree/de7bc7b4b09c). We did not use `adb shell`: the shell sees more than an app does, so old checks look better there than they are.

## Why each check misses

The first 9 checks are the ones `isRooted()` combines.

| # | RootBeer check | What it looks for | Why it misses today | RootVodka |
|---|---|---|---|---|
| 1 | `detectRootManagementApps()` | 12 root apps (SuperSU, KingRoot, Magisk...) | Apps targeting Android 11+ can't see other apps unless they list them in `<queries>`. On our Magisk phone, Android said Magisk was not installed while it was. The list has no KernelSU or APatch app. | Drop |
| 2 | `detectPotentiallyDangerousApps()` | 27 apps that need root (Lucky Patcher, Blackmart...) | Same wall as #1. | Drop |
| 3 | `checkForSuBinary()` | An `su` file in 15 fixed folders plus the app's `PATH` | No root tool we tested leaves `su` where an app can see it. | Drop |
| 4 | `checkForDangerousProps()` | `ro.debuggable=1` or `ro.secure=0` | These describe how the firmware was built, not whether it was rooted. Rooted phones keep `0` and `1`. On our Android 16 and 17 Pixels, apps can't read them at all, and RootBeer counts "can't read" as "not rooted". | Firmware hint |
| 5 | `checkForRWPaths()` | `/system` and similar folders mounted read-write | Systemless root never makes `/system` writable. | Drop |
| 6 | `detectTestKeys()` | Firmware signed with Android's public test keys | Rooting doesn't re-sign the firmware. Test keys mean a custom ROM or a developer build. | Firmware hint |
| 7 | `checkSuExists()` | Output of `which su` | Same missing file as #3. | Drop |
| 8 | `checkForRootNative()` | The #3 search, written in C | C avoids Java hooks, but there is still no file to find. | Drop |
| 9 | `checkForMagiskBinary()` | A `magisk` file in the same folders | Same as #3, on the Magisk phone too. | Drop |
| 10 | `checkForBusyBoxBinary()` | A `busybox` file | Not in `isRooted()`: RootBeer itself dropped it, because phone makers ship busybox on stock phones. | Drop |
| 11 | `detectRootCloakingApps()` | 9 root-hiding apps (RootCloak, Xposed Installer...) | Same wall as #1. Today's hiding (DenyList, Shamiko, susfs) has no app to look up. | Drop |

A *firmware hint* means the phone is not running a normal production build: an engineering build, a custom ROM, or some emulator images. RootVodka reports it under that name, never as root.

## What catches root: an answer the phone's hardware signs

With **hardware key attestation**, your app asks Android for a key, and the phone's secure hardware signs a certificate. The certificate says whether the bootloader is locked and the boot verified. Rooting needs an unlocked bootloader.

Both stock phones and 4 of the 5 rooted ones reported their real state. The fifth, a Nothing Phone (2a) with TrickyStore, reported locked and verified. Our probe did not check who signed that certificate. So the check belongs on your server: verify the signature chain up to Google's root, and reject revoked keys. That server check is RootVodka's next piece.

A mount check for Magisk's traces caught Magisk. It missed APatch and KernelSU, and it flagged Nothing OS's own system overlays as root. It ships only once that false alarm is fixed.

## Phones (2026-11-29)

| Phone | Android | Root |
|---|---|---|
| Pixel 6 | 16 | stock |
| Pixel 7a | 17 | stock |
| Pixel 6 Pro | 16 | Magisk 30.7 |
| Pixel 3a | 12 | APatch |
| Pixel 6a | 17 | KernelSU 3.3.1 |
| Pixel 7a | 16 | KernelSU + TrickyStore |
| Nothing Phone (2a) | 16 | KernelSU + TrickyStore |
