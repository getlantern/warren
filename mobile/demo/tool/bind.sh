#!/bin/sh
# Builds the Go binding (mobile/groups) into the app: groups.aar for
# Android, Groups.xcframework for iOS and for macOS. They're build outputs (tens of
# MB), kept out of git; run this before `flutter run` and after Go changes.
set -eu
demo=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$demo/../.." && pwd)
cd "$repo"
platform=${1:-all}
case "$platform" in
all | android | ios | macos) ;;
*)
	echo "usage: tool/bind.sh [all|android|ios|macos]" >&2
	exit 2
	;;
esac
# bind OUT ARGS...: gomobile bind into a temporary sibling of OUT, which
# replaces OUT only once the build succeeds, so a failed one (a Go compile
# error, say) leaves the last good binding in place.
bind() {
	out=$1
	shift
	dir=$(dirname "$out")
	mkdir -p "$dir"
	tmp=$(mktemp -d "$dir/.bind.XXXXXX")
	if ! gomobile bind "$@" -o "$tmp/$(basename "$out")" ./mobile/groups; then
		rm -rf "$tmp"
		echo "bind failed: kept the previous $(basename "$out")" >&2
		return 1
	fi
	rm -rf "$out"
	mv "$tmp/$(basename "$out")" "$out"
	rm -rf "$tmp"
}
if [ "$platform" = all ] || [ "$platform" = android ]; then
	: "${ANDROID_HOME:=$HOME/Library/Android/sdk}" # macOS's default; set it elsewhere
	export ANDROID_HOME
	if [ -z "${ANDROID_NDK_HOME:-}" ]; then
		ndk=$(ls "$ANDROID_HOME/ndk" 2>/dev/null | sort -V | tail -1)
		if [ -z "$ndk" ]; then
			echo "no Android NDK in $ANDROID_HOME/ndk: install one (sdkmanager --install ndk;<version>) or set ANDROID_NDK_HOME" >&2
			exit 1
		fi
		ANDROID_NDK_HOME=$ANDROID_HOME/ndk/$ndk
	fi
	export ANDROID_NDK_HOME
	bind "$demo/android/app/libs/groups.aar" -target=android -androidapi 24
	echo "built android/app/libs/groups.aar"
fi
if [ "$platform" = all ] || [ "$platform" = ios ]; then
	bind "$demo/ios/Groups/Groups.xcframework" -target=ios,iossimulator -iosversion 15
	echo "built ios/Groups/Groups.xcframework"
fi
if [ "$platform" = all ] || [ "$platform" = macos ]; then
	# The Go runtime's floor (Go 1.26: macOS 12); unset, it's the SDK's.
	bind "$demo/macos/Groups/Groups.xcframework" -target=macos -macosversion 12.0
	echo "built macos/Groups/Groups.xcframework"
fi
