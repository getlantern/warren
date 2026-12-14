import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  // Quitting is how a desktop app ends (a phone's is killed): the window
  // goes, and the groups leave and save before the app does
  // (terminateLater), for at most ten seconds from the quit, a logout's or
  // shutdown's included, so it never holds up the session: what a cut-off
  // close leaves unsaved is synced again from peers. This replaces
  // FlutterAppDelegate's own answer, so Dart's exit requests
  // (AppLifecycleListener.onExitRequested) aren't asked on macOS; the app
  // makes none.
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    sender.windows.forEach { $0.orderOut(nil) }
    GroupsBridge.shared.closeForQuit(within: 10) { sender.reply(toApplicationShouldTerminate: true) }
    return .terminateLater
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
