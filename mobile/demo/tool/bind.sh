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
	mkdir -p "$demo/android/app/libs"
	gomobile bind -target=android -androidapi 24 -o "$demo/android/app/libs/groups.aar" ./mobile/groups
	echo "built android/app/libs/groups.aar"
fi
if [ "$platform" = all ] || [ "$platform" = ios ]; then
	mkdir -p "$demo/ios/Groups"
	rm -rf "$demo/ios/Groups/Groups.xcframework"
	gomobile bind -target=ios,iossimulator -iosversion 15 -o "$demo/ios/Groups/Groups.xcframework" ./mobile/groups
	echo "built ios/Groups/Groups.xcframework"
fi
if [ "$platform" = all ] || [ "$platform" = macos ]; then
	mkdir -p "$demo/macos/Groups"
	rm -rf "$demo/macos/Groups/Groups.xcframework"
	# The Go runtime's floor (Go 1.26: macOS 12); unset, it's the SDK's.
	gomobile bind -target=macos -macosversion 12.0 -o "$demo/macos/Groups/Groups.xcframework" ./mobile/groups
	echo "built macos/Groups/Groups.xcframework"
fi
