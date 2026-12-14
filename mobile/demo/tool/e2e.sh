#!/bin/bash
# End to end on one Mac: a local overlay router, a groupdemo device that
# founds a group and invites, and the app in the iOS simulator joining it
# (integration_test/two_devices_test.dart, through the real channels and
# the Go binding). The phone posts and shares a photo; the CLI hears the
# post, fetches the photo whole, and answers.
#
#	tool/bind.sh ios && tool/e2e.sh [simulator name or UDID]
#	tool/bind.sh macos && tool/e2e.sh macos      (the desktop app)
set -u
demo=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$demo/../.." && pwd)
work=$(mktemp -d)
sim=${1:-iPhone 16}
pids=()
cleanup() {
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done
	echo "logs in $work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- cli"; cat "$work/cli.out"; echo "--- app"; tail -30 "$work/app.out"; exit 1; }
waitfor() { # file pattern seconds
	for _ in $(seq "$3"); do grep -q -- "$2" "$1" && return 0; sleep 1; done
	return 1
}

(cd "$repo" && go build -o "$work/groupdemo" ./cmd/groupdemo) || exit 1
"$work/groupdemo" -router 127.0.0.1 -addr 127.0.0.1:0 >"$work/router.out" 2>&1 &
pids+=($!)
waitfor "$work/router.out" "-seeds" 20 || fail "router never came up"
seeds=$(grep -o -- '-seeds [^ ]*' "$work/router.out" | awk '{print $2}')
echo "router at $seeds"

mkfifo "$work/cli.in"
exec 3<>"$work/cli.in"
"$work/groupdemo" -seeds "$seeds" -dir "$work/cli" <"$work/cli.in" >"$work/cli.out" 2>&1 &
pids+=($!)
waitfor "$work/cli.out" "type help" 60 || fail "cli never came up"
echo "create family" >&3
waitfor "$work/cli.out" "created" 60 || fail "create"
echo "invite" >&3
waitfor "$work/cli.out" "warren-invite:" 60 || fail "invite"
link=$(grep -o 'warren-invite:[^ ]*' "$work/cli.out" | tail -1)
echo "invited"

[ "$sim" = macos ] || xcrun simctl boot "$sim" 2>/dev/null
(cd "$demo" && flutter test integration_test/two_devices_test.dart -d "$sim" \
	--dart-define=SEEDS="$seeds" --dart-define=LINK="$link" >"$work/app.out" 2>&1; echo "APP EXIT $?" >>"$work/app.out") &
pids+=($!)

# Sync now and then (each sync is a connection to every member, and a
# member takes three a minute from one caller) until the phone's post is in.
heard=
for _ in $(seq 24); do
	sleep 10
	grep -q "hello from the phone" "$work/cli.out" && heard=1 && break
	grep -q "APP EXIT" "$work/app.out" && break
	if grep -q "E2E joined" "$work/app.out"; then echo "sync" >&3; sleep 15; fi
done
[ -n "$heard" ] || fail "the phone's post never reached the cli"
echo "cli heard the phone"

# The photo first, while the phone is still online to serve it: it closes
# once it hears back.
waitfor "$work/cli.out" 'file "beach.png"' 60 || { echo "sync" >&3; waitfor "$work/cli.out" 'file "beach.png"' 60; } || fail "the photo's announcement never reached the cli"
line=$(grep 'file "beach.png"' "$work/cli.out" | head -1)
author=$(echo "$line" | awk '{print $2}')
file=$(echo "$line" | awk '{print $NF}')
echo "fetch $author $file $work/beach.png" >&3
waitfor "$work/cli.out" "fetched" 120 || fail "the cli never fetched the photo"
grep -q "fetched 200070 bytes" "$work/cli.out" || fail "the photo came through wrong: $(grep fetched "$work/cli.out")"
head -c 8 "$work/beach.png" | xxd -p | grep -q '^89504e470d0a1a0a$' || fail "the photo isn't a PNG"
echo "cli fetched the photo whole"
echo "post hello from the cli" >&3

waitfor "$work/app.out" "APP EXIT" 240 || fail "the app test never finished"
grep -q "APP EXIT 0" "$work/app.out" || fail "the app test failed"
grep -q "E2E heard back" "$work/app.out" || fail "the app never heard back"
echo "PASS: the phone joined, posted, shared a photo the cli fetched whole, and heard back"
