#!/usr/bin/env bash
# Local development entry point. Release packaging uses build.sh directly.
set -euo pipefail
cd "$(dirname "$0")/../.."
source_app="$PWD/dist/macos/Shixpeer Ward.app"
target_app='/Applications/Shixpeer Ward.app'
plist="$target_app/Contents/Info.plist"
export WARD_VERSION="${WARD_VERSION:-$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")}"
export WARD_BUILD="${WARD_BUILD:-$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")}"
if [[ -z "${WARD_SIGN_IDENTITY:-}" ]]; then
    WARD_SIGN_IDENTITY=$(codesign -dv --verbose=2 "$target_app" 2>&1 | sed -n 's/^Authority=\(Developer ID Application:.*\)/\1/p' | head -1)
fi
: "${WARD_SIGN_IDENTITY:?Set WARD_SIGN_IDENTITY to your Developer ID Application identity}"
export WARD_SIGN_IDENTITY
export WARD_SPARKLE="${WARD_SPARKLE:-1}"
bash apps/macos/build.sh
codesign --verify --deep --strict "$source_app"
# Stop only this checkout's staged copy and the installed copy, for this user.
python3 - "$source_app/Contents/MacOS/Ward" "$target_app/Contents/MacOS/Ward" <<'PY'
import os, signal, subprocess, sys, time
paths = sys.argv[1:]
def instances():
    found = []
    for row in subprocess.check_output(['ps', '-axo', 'pid=,uid=,command='], text=True).splitlines():
        fields = row.strip().split(None, 2)
        if len(fields) != 3 or int(fields[1]) != os.getuid(): continue
        if any(fields[2] == path or fields[2].startswith(path+' ') for path in paths): found.append(int(fields[0]))
    return found
for pid in instances():
    try: os.kill(pid, signal.SIGTERM)
    except ProcessLookupError: pass
end = time.monotonic()+15
while instances():
    if time.monotonic() >= end: raise SystemExit('Ward did not quit; installation stopped before replacing it.')
    time.sleep(.1)
PY
ditto "$source_app" "$target_app"
codesign --verify --deep --strict "$target_app"
open -a "$target_app"
