#!/bin/sh
# Builds the Go binding (mobile/groups) into the app: groups.aar for
# Android and Groups.xcframework for iOS. They're build outputs (tens of
# MB), kept out of git; run this before `flutter run` and after Go changes.
set -eu
demo=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$demo/../.." && pwd)
cd "$repo"
platform=${1:-all}
if [ "$platform" = all ] || [ "$platform" = android ]; then
	: "${ANDROID_HOME:=$HOME/Library/Android/sdk}"
	export ANDROID_HOME
	: "${ANDROID_NDK_HOME:=$ANDROID_HOME/ndk/$(ls "$ANDROID_HOME/ndk" | sort -V | tail -1)}"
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
