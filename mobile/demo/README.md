# Warren demo app

A Flutter app for private groups over warren: create a group, invite
someone with a link, chat and share photos, with no server holding the
messages. It runs the Go library through its mobile binding
([`mobile/groups`](../groups)), bridged to Dart by a method and an event
channel (`MainActivity.kt`, `AppDelegate.swift`, `lib/groups.dart`).

Devices find each other through a community overlay's routers, so the app
needs a bootstrap node to start from. It defaults to a local router on port
7000, for trying the app on one machine (`127.0.0.1:7000` from macOS or the
iOS simulator). From the repository root:

```sh
go run ./cmd/groupdemo -router 127.0.0.1 -addr 127.0.0.1:7000
```

A physical phone needs a router it can reach. An Android emulator reaches
that router on the Mac at `10.0.2.2:7000` (its default), but not the devices
the overlay knows at `127.0.0.1`, which to the emulator is itself. For it,
run the router and any `groupdemo` devices on the Mac's LAN address
(`-router <LAN IP> -addr <LAN IP>:7000`, `-seeds <LAN IP>:7000`), and build
every app in that setup (the emulator's, and macOS or the simulator too)
with `--dart-define=BOOTSTRAP=<LAN IP>:7000`.

For devices on different networks, run one on a host with a public address
(`-router <public IP> -addr :6881`) and build the app with
`--dart-define=BOOTSTRAP=<host>:6881`, or enter it under Advanced at first run.

A bootstrap entered under Advanced is saved, and it outlasts a rebuild: an
app that saved one keeps using it whatever `BOOTSTRAP` the new build has.
While it answers, the app opens straight to its home screen, which has no
bootstrap setting. If it stops answering, setup opens with it under
Advanced, to change. To return to the build's default sooner, clear the
app's data (on Android, its storage in Settings; on iOS, delete the app),
which also deletes the device's groups and signing keys.

The macOS app routes for the overlay once it shows it's reachable (the
binding's `Options.Promote`): after its outside address has held for ten
minutes behind a NAT that maps the same way to every peer, it tries routing,
and stays a router if two strangers reach it within fifteen. The home
screen's greeting says so ("trying to route", "routing for the overlay").
Phones don't: routing costs traffic and battery.

On a home connection that usually needs a port forward: most home routers
let no stranger in. The macOS app's "Open a port on my router" switch (under
Advanced at setup, and on the home screen) asks the router for one, by UPnP
or NAT-PMP (the binding's `Options.PortMap`), and shows what it forwards. It
is off until you turn it on, since it opens a port to the internet;
switching it reopens the groups, as the binding fixes it for a client's
life.

## Building

From `mobile/demo`:

```sh
tool/bind.sh            # the Go binding: android/app/libs/groups.aar, ios/ and macos/Groups/Groups.xcframework
flutter run             # on a device or simulator
flutter run -d macos    # or on the Mac itself
```

`tool/bind.sh` needs `gomobile` and `gobind` at the version `go.mod` pins
(`go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind`
from the repository root; older ones lack `-macosversion`),
the Android NDK, and Xcode. Its outputs are build products, kept out of git;
run it again after a change to the Go code.

## Testing

- `flutter test`: the Dart API over a mocked channel.
- `tool/e2e.sh` (or `tool/e2e.sh macos`, the desktop app): end to end on one Mac. A local router, a `groupdemo`
  device that founds a group and invites, and the app in the iOS simulator
  (`integration_test/two_devices_test.dart`, through the real channels and
  Go library) joining it. The phone posts and shares a photo; the CLI hears
  the post, fetches the photo whole, and answers; the phone hears back.
- `tool/screens.sh OUTDIR`: drives the real UI against a CLI-filled group
  and screenshots each screen.

## Limits

- Release builds are signed with the debug key, as Flutter's template
  does: fine for a demo, but a build anyone else installs needs a real
  keystore (`android/app/build.gradle.kts`).
- Nothing in the app's storage is backed up or transferred (Android's
  backup rules, iOS's excluded-from-backup flag): it holds this device's
  signing keys, and a copy on another phone would fork its logs.

- Entries carry no time, so a chat orders them as this device first saw
  them (its own posts where it sent them). History that arrives late lands
  late: the app syncs after joining to bring it first.
- A photo shared stays readable in the app's storage until the app forgets
  it (`Groups.forget`); a withdrawn one's copy isn't removed on its own yet.
