# FileLocker
A file lock system to keep you important  digital assets protected from loose. Using biometrics and file encrypted system anyone has no opportunity of sniping what your data look like.

![A fresh locker, empty](docs/locker-empty.jpg)

*A fresh locker — created empty, every door on the face: ADD FILE, LOCK, EXPORT BACKUP, RESTORE BACKUP.*

![The locker unlocked, nine files sealed](docs/locker-files.jpg)

*Unlocked — nine files sealed, each listed with its size and the date it was sealed.*

![The Export backup dialog](docs/export-backup.jpg)

*EXPORT BACKUP asks for a passphrase, typed twice. The passphrase is the backup's only key — there is no recovery.*

---

A fingerprint-locked vault for critical files — contracts, birth certificates,
ID cards, documents that must not travel in the open — written in **plain Java**,
built **without Gradle**, and small enough to read all of it (two Java files;
the main one runs about 1,240 lines), so you can understand every statement.

## What it does

- **Seals files one by one** with AES-256-GCM. A sealed file is the original
  bytes plus 28 bytes of seal (a 12-byte IV and the GCM tag) — the body is
  carried 1:1, never compressed, never re-encoded.
- **One key for the whole locker**, held in the Android KeyStore and bound to
  biometric authentication: the key refuses every use until the owner
  authenticates, and it invalidates itself if a new fingerprint is enrolled.
- **Files move only through the system picker** (Storage Access Framework).
  The app holds **no storage permission** and **no INTERNET permission**,
  and backups by the system are off (`allowBackup="false"`).
- **Open** decrypts to a temporary copy, shown through a small hand-rolled
  ContentProvider; the temp copy is wiped when you come back, when the
  locker locks, and on cold start.
- **Restore** copies a file back out to a place you pick. The sealed copy
  stays in the locker.
- **Backup & restore of the whole locker** (v1.2): EXPORT BACKUP seals every
  file into one backup file under a key derived from a passphrase you set
  (PBKDF2 → AES-256-GCM). RESTORE BACKUP opens that file in any install and
  re-seals each file under that phone's own key — so the vault's contents
  survive a lost or replaced phone. Both directions are all-or-nothing:
  nothing is written or committed until the backup's seal verifies end to
  end, so a wrong passphrase restores nothing.
- **Delete** and **Reset Locker** both stand behind a confirm dialog *and*
  a fresh biometric prompt. The dialog only asks; the finger decides.
- **Auto-lock** when you leave the app (paused while its own picker or a
  viewer is up), and an **orphan sweep** at unlock removes any sealed blob
  the index no longer claims.
- Sealing a file **does not touch the original** where you picked it. The
  locker keeps its own sealed copy; what you do with the original is yours.

## The honest limits — read this before trusting it

- The KeyStore key **cannot be exported**, by design. If the app is
  uninstalled or its key is invalidated, the sealed files *on that phone*
  become unrecoverable — that is the price of a key that cannot leak, and
  it is also why an update must always be signed with the same key as the
  install it replaces. Since v1.2 the answer is the backup above: export
  one while the locker is healthy, keep it somewhere safe, and the
  *contents* are no longer hostage to one phone.
- This protects files **at rest, on this phone**. It does not protect a
  file while you are viewing it (a decrypted copy exists for the viewer).
  And a backup is only as strong as its passphrase — there is no recovery
  if you forget it.

## How it works, block by block

Everything lives in `MainActivity.java` except the viewer bridge. The
sections are bannered in the source, in this order:

| # | Block | Where | Job |
|---|-------|-------|-----|
| 1 | Capability readout | `MainActivity` | reports what the phone offers (biometrics, keystore) before anything is trusted |
| 2 | Crypto | `MainActivity` ("BioVault construction") | the KeyStore key and the AES-256-GCM seal/open, streamed in 64 KB chunks so a file never sits whole in memory |
| 3 | Sealed storage | `MainActivity` | writes and reads the sealed blobs in the app's private folder |
| 4 | Index | `MainActivity` | the sealed list of entries; re-sealed after every change, itself behind a biometric prompt |
| 5 | Unlock / lock | `MainActivity` | the two states of the locker and what each wipes |
| 6 | Add flow | `pickFile` → `sealPickedFile` | picker in, sealed blob + sealed index out (two prompts: one for the file, one for the list) |
| 7 | Entry actions | `openFile`, `restoreTo`, delete | view via temp copy, copy out, or destroy — each gated |
| 8 | Backup & restore | `MainActivity` ("flows: backup & restore") | the whole vault out under a passphrase, and back in under a new phone's key — all-or-nothing both ways |
| 9 | Reset | `MainActivity` | the gated wipe of blobs, index, and key |
| 10 | Viewer bridge | `FileProvider.java` | a ContentProvider jailed to the temp-view folder by canonical path; serves one file to one viewer, grants nothing else |

## Build it

You need JDK 17+ and the Android SDK (platform android-34, build-tools).
No Gradle, no Android Studio.

```bash
bash build.sh
```

The APK lands in `build/FileLocker.apk`, signed with your debug key —
fine for study and testing. In Termux the same script works if you point
`ANDROID_HOME` (or the individual tool variables) at your SDK.

For a **release** signed with your own key:

```bash
KEYSTORE_FILE=my.keystore KEYSTORE_PASS=... KEY_ALIAS=... KEY_PASS=... \
  bash build.sh
```

The version lives in `AndroidManifest.xml` (`versionCode` / `versionName`).
Android grades updates by `versionCode`: same package, same key, higher
code — or the update will not install over the old one.

### GitHub Actions (optional)

- **Build APK** runs on every push and offers the APK as an artifact.
- **Release APK** runs when you push a tag like `v1.2` and publishes a
  release whose asset carries its tag: `FileLocker-v1.2.apk`.
- Add a `KEYSTORE_B64` secret (base64 of your keystore) plus `KEYSTORE_PASS`,
  `KEY_ALIAS`, `KEY_PASS` and releases sign with your key. Without them,
  a temporary debug key is used — fine for study, but it cannot update an
  earlier install.

## Study it

Read in this order: the manifest first (it is the app's whole promise to
the system — two permissions, backups off), then the crypto block, then
the add flow end to end. Then try, one at a time:

1. Seal a file and find the +28 bytes: compare the sealed blob's size
   with the original.
2. Read `FileProvider.resolve()` and explain the jail to yourself:
   what happens if a viewer asks for a path outside the view folder?
3. Follow a temp copy's whole life: where it is born, who may read it,
   and the three moments it is wiped.
4. Find the two prompts in the add flow and why the index needs its own.
5. Break it on purpose: enroll a new fingerprint and watch what the key
   does — on a test install, with nothing sealed that you need.
6. Trace the backup: one stream, one seal. Why does a wrong passphrase
   restore *nothing* instead of restoring garbage? Find the exact line
   where the verdict lands.

Every statement must be understood. That is the exercise.

## License

GNU GPL v2 — see `LICENSE`.

Developed by Bain Amigo. Built on a phone, with Termux and the Android
SDK command-line tools — no desktop, no IDE.
