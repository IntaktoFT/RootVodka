# Why RootBeer no longer catches root

If your app relies on RootBeer, a rooted phone can pass `isRooted()` today. We copied RootBeer's checks line by line into a test app and ran them on a rooted phone. Every check returned `false`.

This file goes through RootBeer's checks one by one: what each looks for, what it found on rooted phones, and why it misses. It is also the record of what RootVodka drops from RootBeer, and why.

## RootBeer looks for traces that modern root no longer leaves

RootBeer was built when rooting meant copying an `su` file into `/system` and installing a "superuser" app. Today's root tools (Magisk, KernelSU, APatch) are *systemless*: they leave the system partition untouched. In our tests, none of them left `su`, their own files, or a writable system folder where an ordinary app could see them. So RootBeer keeps looking in places that are now empty.

## How we tested

Every check ran inside a normal app with zero permissions, targeting Android 16 (API 36). That is the view your app gets. We did not use `adb shell`: the shell runs as a different user with different security rules, so it sees more than an app does and makes old checks look better than they are.

- **Exact run:** RootBeer's 11 checks, copied with the same lists and logic from [scottyab/rootbeer@de7bc7b](https://github.com/scottyab/rootbeer/tree/de7bc7b4b09c), in [`RootBeerReplica.java`](probe/java/com/rootvodka/probe/RootBeerReplica.java). Phone: Pixel 3a, Android 12, rooted with APatch.
- **Wide run:** the same kinds of checks with our own lists, on 7 phones (5 rooted, 2 stock). It looked for `su`, `magisk` and `busybox` in 11 folders (7 of RootBeer's 15, plus 4 newer ones). It asked Android for 7 root apps, including Magisk, KernelSU and APatch. It also read `Build.TAGS`, system properties and the mount table.

The phone list is at the end of this file.

## Every RootBeer check missed root

The first 9 rows are the checks `isRooted()` combines. The last 2 are optional extras.

| # | RootBeer check | What it looks for | What it found on rooted phones | Why it misses today | RootVodka |
|---|---|---|---|---|---|
| 1 | `detectRootManagementApps()` | Asks Android if any of 12 root apps is installed (SuperSU, KingRoot, Magisk...) | Nothing. On the Magisk phone, Android answered "not installed" while Magisk *was* installed. (exact + wide) | Apps targeting Android 11 or newer can't see other installed apps unless the manifest lists them in `<queries>`. Google Play requires that target for new apps and updates. Even when listed, Magisk can rename its app and Hide My Applist can hide it. The list has no KernelSU or APatch app. | Drop |
| 2 | `detectPotentiallyDangerousApps()` | The same question for 27 apps that need root (Lucky Patcher, Blackmart, EdXposed...) | Nothing. (exact) | Same wall as #1. The list names none of today's tools, such as LSPosed or Hide My Applist. | Drop |
| 3 | `checkForSuBinary()` | A file named `su` in 15 fixed folders plus every folder in the app's `PATH` (21 folders on our phone) | Nothing. (exact + wide) | No root tool we tested left `su` where an ordinary app can see it. | Drop |
| 4 | `checkForDangerousProps()` | `getprop` output containing `ro.debuggable=1` or `ro.secure=0` | Normal values (`0` and `1`) wherever the app could read them. On 5 of 7 phones (all Pixels on Android 16 and 17), the app could not read these two properties at all. RootBeer counts "could not read" as "not rooted". (exact + wide) | These properties describe how the firmware was built, not whether someone rooted it. A rooted phone keeps its release values. | Move to "non-production firmware" hint |
| 5 | `checkForRWPaths()` | `mount` output showing `/system`, `/vendor/bin`, `/sbin` or `/etc` mounted read-write | Nothing. (exact + wide) | Systemless root never makes `/system` writable. Writing into `/system` is how rooting worked before Magisk. | Drop |
| 6 | `detectTestKeys()` | Firmware signed with Android's public test keys (`Build.TAGS` contains `test-keys`) | `release-keys` on every phone, rooted ones included. (exact + wide) | Rooting does not re-sign the firmware. Test keys point to a custom ROM or a developer build. | Move to "non-production firmware" hint |
| 7 | `checkSuExists()` | Output of `which su` | No output. (exact) | It searches the `PATH` for the same `su` file as #3, which isn't there. | Drop |
| 8 | `checkForRootNative()` | The same `su` search as #3, written in C | Nothing. (exact, using the same `open()` system call from Java) | RootBeer moved this search to C so Java hooks can't fake the answer. With no file to find, the language makes no difference. | Drop |
| 9 | `checkForMagiskBinary()` | A file named `magisk` in the same 21 folders | Nothing, on the Magisk phone too. (exact + wide) | Same as #3. | Drop |
| 10 | `checkForBusyBoxBinary()` *(not in `isRooted()`)* | A file named `busybox` in the same folders | Nothing. (exact + wide) | RootBeer already dropped it from the default check: "many manufacturers leave this binary on production devices" (RootBeer source comment). | Drop |
| 11 | `detectRootCloakingApps()` *(not in `isRooted()`)* | 9 apps that hide root (RootCloak, Xposed Installer, Cydia Substrate...) | Nothing. (exact, package half only) | Same wall as #1. Today's hiding (Magisk DenyList, Shamiko, susfs) runs in the system and the kernel. There is no app to look up. | Drop |
| | **`isRooted()`** | The 9 checks above, combined | **`false` on the rooted phone.** (exact) | Every input missed. | |

## Two checks still say something, just not about root

`ro.debuggable=1`, `ro.secure=0` and `test-keys` tell you the firmware is not a normal production build: an engineering build, a custom ROM, or some emulator images. RootVodka keeps them under that label. It never reports them as root.

## What catches root today: an answer the phone's hardware signs

The one signal that separated rooted phones from stock phones was **hardware key attestation**. Your app asks Android to create a key. The phone's secure hardware then signs a certificate that states whether the bootloader is locked and whether the system booted verified. Rooting needs an unlocked bootloader, so the certificate shows it.

In the wide run:

- Both stock phones reported a locked bootloader and verified boot. No false alarm.
- 4 of 5 rooted phones reported an unlocked bootloader and unverified boot.
- 1 rooted phone (Nothing Phone (2a) with TrickyStore) reported locked and verified. TrickyStore answers in place of the secure hardware and signs the certificate with a *keybox*: a hardware key copied out of another phone. Our probe read the certificate without checking who signed it.

So a check that only runs on the phone can be faked. Your server has to check the certificate: its signature chain up to Google's root, and Google's list of revoked keys. That server check is the next piece of RootVodka.

We also tested a mount check that looks for Magisk's traces in the app's own mount table. It caught Magisk. It missed APatch and KernelSU. It raised a false alarm on a stock Nothing Phone (2a), whose firmware mounts its own overlays. RootVodka ships it only after that false alarm is fixed.

## Repeat the test

See [Run the probe](README.md#run-the-probe) in the README. Lines starting with `rb_` are RootBeer's checks. The rest are RootVodka's candidates.

## Phones

| Phone | Android | Root | Run |
|---|---|---|---|
| Pixel 6 | 16 | none (stock, locked) | wide |
| Pixel 7a | 17 | none (stock, locked) | wide |
| Pixel 6 Pro | 16 | Magisk | wide |
| Pixel 3a | 12 | APatch (+ TrickyStore) | wide + exact |
| Pixel 6a | 17 | KernelSU | wide |
| Pixel 7a | 16 | KernelSU (+ TrickyStore) | wide |
| Nothing Phone (2a) | 16 | KernelSU (+ TrickyStore) | wide |

Both runs took place on 2026-11-29. We did not record the root tools' version numbers. The exact run covers one rooted phone so far. Running it on the other phones is the next step.
