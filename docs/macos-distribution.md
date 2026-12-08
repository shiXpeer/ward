# macOS distribution

User flow: open https://ward.shixpeer.com → download the matching DMG → drag
Ward into Applications → open it and choose notification/login preferences.
The first-launch screen requests no administrator or Full Disk Access rights.
System settings remain under user control.

## One-time setup on the release Mac

1. In Xcode → Settings → Accounts → Manage Certificates, install a **Developer ID
   Application** certificate with its private key. `Apple Development` cannot be
   used for this distribution. Confirm using `security find-identity -v -p codesigning`.
   Apple may require the Account Holder to create this certificate. A team
   administrator/developer role alone may not be sufficient; select the correct
   Team or ask its owner to provision the identity securely.
2. Store notarization credentials using `xcrun notarytool store-credentials ward-notary`.
   Enter credentials locally; never put them in source control or chat.
3. Sparkle 2.10.1 is pinned by SHA-256. Its release-signing key uses Keychain account
   `com.shixpeer.ward`. It has already been created on the current release Mac.
   Securely back it up using Sparkle's official key export mechanism; do not
   generate a replacement for an existing app. Only its public key ships in Info.plist.

## Build and notarize

```sh
export WARD_SIGN_IDENTITY='Developer ID Application: Your Name (TEAMID)'
export WARD_NOTARY_PROFILE=ward-notary
bash packaging/macos/release.sh 0.5.0 500 arm64
# On the same Mac, Intel cross-build:
bash packaging/macos/release.sh 0.5.0 500 x86_64
```

Version/build numbers must increase. The script signs nested helpers with hardened
runtime, notarizes/staples the app and DMG, assesses Gatekeeper, then signs the final
DMG using Sparkle Ed25519 and records SHA-256. It fails before publishing if any
verification fails. Archives and keys are not committed. Build architectures
sequentially because they share the intermediate app bundle.

```sh
bash packaging/macos/publish.sh 0.5.0 500 arm64
bash packaging/macos/publish.sh 0.5.0 500 x86_64
```

Uploads go to a GitHub draft, without overwriting an existing asset. Review and
publish it. Existing portable-agent automation uploads into an existing draft when present.
Create the draft before pushing its tag when both macOS and portable artifacts
should be reviewed and published together.

## Publish metadata

Use `packaging/macos/update-feed.py VERSION BUILD ARCH DMG` after publication.
It verifies Apple stapling and Sparkle's archive signature and updates the local
site's architecture-specific appcast/download links. Other architectures are retained. Deploy only
`site/` to the backend deployment's `site/` directory (do not replace its volumes).
Run `bash packaging/macos/deploy-site.sh SSH_HOST` to upload the static site.
The edge serves `/` and `/releases/` locally; the database routes are unchanged.
The appcast is on Ward; DMGs come directly from GitHub Releases.

The default developer build has no Sparkle dependency. Set `WARD_SPARKLE=1` to
exercise integration locally. Do not publish ad-hoc developer DMGs as ready releases.

## Verify on another Mac

Download via the website, mount DMG, copy to Applications and launch. Confirm no
unidentified-developer workaround is required, notification/login choices work,
Database selects Ward, and the Ward menu contains “Check for Ward Updates…”.
Test an older notarized build against a newer signed release: quit/install/relaunch
must succeed and preserve local reports/settings. A corrupt archive must fail.
End-to-end notarization/update validation requires the distribution certificate
and two real signed release builds; fixture tests alone do not establish this.

## Automatic Ward update offers

The app probes its Sparkle feed shortly after launch (after first-run setup), then
once every six hours while running. Probing does not install or open modal update
windows. A valid update produces a persistent in-app offer. With application
notifications enabled and macOS permission granted, Ward sends one actionable
notification per build; failed/denied notification delivery is not marked as sent.
The notification and in-app Update Ward button start Sparkle's interactive update
flow. Generic application notifications exclude Ward to avoid duplicate alerts.

## System notification destinations

App/system update notifications carry `ward.destination=applications`; clicking
opens `local:applications` via the same navigation path as the status menu. The
Available updates tab and left menu are synchronized, even when Applications was
already open on another tab. Findings, servers and Ward's own updater have their
own explicit destinations. Dismissals/unknown actions do nothing. Legacy delivered
notifications are recognized by Ward's earlier exact titles/own-update identifier.
Cold-launch clicks are queued until the model/window navigation connection is
ready. Reopening the window preserves the selected page rather than resetting it
to Home. Settings' Send test notification emits an Applications navigation test;
it does not fabricate update availability or install anything.

## macOS owner authorization

Apple Silicon macOS updates request a local owner account and login password in
Ward's secure input dialog. macOS separately grants temporary administrator
approval to the existing fixed updater launcher. Intel and non-OS updates retain
the standard path. The password is not placed in argv, environment, Keychain,
regular files, report data or logs. A root-created FIFO, accessible only to the
requesting UID, feeds a short-lived receiver and an anonymous pipe to Apple's
`softwareupdate --user ACCOUNT --stdinpass`. The receiver has a 60-second timeout
and removes the FIFO; the in-app byte buffer is cleared after transmission.
This does not change account ownership, security policy or automatic restart.

Failed installations remove the stale progress bar and say Installation stopped
with the cause. A monitoring timeout is distinguished from a confirmed failed
exit: it does not claim that an ongoing system installation was cancelled.
Fixture tests cover stdin delivery, credential-free arguments/logs, unsafe
channels and failed completion. A live OS install requires the user's own login
password and is not executed by the test suite.
