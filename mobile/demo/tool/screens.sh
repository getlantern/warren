#!/bin/bash
# Screenshots of the app's screens in the iOS simulator, with a group the
# CLI fills: tool/bind.sh ios && tool/screens.sh OUTDIR [simulator]
set -u
demo=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$demo/../.." && pwd)
out=${1:?OUTDIR}
sim=${2:-iPhone 16}
work=$(mktemp -d)
mkdir -p "$out"
pids=()
trap 'for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done' EXIT
waitfor() { for _ in $(seq "$3"); do grep -q -- "$2" "$1" && return 0; sleep 1; done; return 1; }

(cd "$repo" && go build -o "$work/groupdemo" ./cmd/groupdemo) || exit 1
"$work/groupdemo" -portmap=false -router 127.0.0.1 -addr 127.0.0.1:0 >"$work/router.out" 2>&1 &
pids+=($!)
waitfor "$work/router.out" "-seeds" 20 || exit 1
seeds=$(grep -o -- '-seeds [^ ]*' "$work/router.out" | awk '{print $2}')
mkfifo "$work/cli.in"
exec 3<>"$work/cli.in"
"$work/groupdemo" -portmap=false -seeds "$seeds" -dir "$work/cli" <"$work/cli.in" >"$work/cli.out" 2>&1 &
pids+=($!)
waitfor "$work/cli.out" "type help" 60 || exit 1
echo "create Taylor family" >&3
waitfor "$work/cli.out" "created" 60 || exit 1
echo "post Dinner at six? Bringing the good bread." >&3
echo "invite" >&3
waitfor "$work/cli.out" "warren-invite:" 60 || exit 1
link=$(grep -o 'warren-invite:[^ ]*' "$work/cli.out" | tail -1)
# A photo to share: the app's own icon, for something to look at.
cp "$demo/ios/Runner/Assets.xcassets/AppIcon.appiconset/Icon-App-1024x1024@1x.png" "$work/lantern.png"

xcrun simctl boot "$sim" 2>/dev/null
(cd "$demo" && flutter test integration_test/screens_test.dart -d "$sim" \
	--dart-define=SEEDS="$seeds" --dart-define=LINK="$link" >"$work/app.out" 2>&1; echo "APP EXIT $?" >>"$work/app.out") &
pids+=($!)
taken=" " # this run's shots: an older run's files in OUTDIR are overwritten
for _ in $(seq 600); do
	sleep 1
	for name in $(grep -o 'SHOT [a-z-]*' "$work/app.out" | awk '{print $2}'); do
		case "$taken" in *" $name "*) continue ;; esac
		if ! xcrun simctl io "$sim" screenshot "$out/$name.png" >"$work/shot.log" 2>&1; then
			echo "screenshot $name failed:"; cat "$work/shot.log"; exit 1
		fi
		taken="$taken$name "
		echo "shot $name"
	done
	if grep -q JOINED "$work/app.out" && ! grep -q "lantern.png" "$work/cli.out"; then
		sleep 3
		echo "post Welcome in, Rachel." >&3
		echo "share $work/lantern.png" >&3
		echo "sync" >&3
	fi
	grep -q "APP EXIT" "$work/app.out" && break
done
grep "APP EXIT" "$work/app.out"
if ! grep -q "APP EXIT 0" "$work/app.out"; then
	echo "the app test failed:"; tail -40 "$work/app.out"; exit 1
fi
