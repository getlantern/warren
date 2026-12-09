import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  // Quitting is how a desktop app ends (a phone's is killed): the window
  // goes, and the groups leave and save before the app does
  // (terminateLater). A logout, restart or shutdown (a quit with a reason)
  // waits only briefly, never holding up the session: what's unsaved then
  // is synced again from peers. This replaces FlutterAppDelegate's own
  // answer, so Dart's exit requests (AppLifecycleListener.onExitRequested)
  // aren't asked on macOS; the app makes none.
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    let event = NSAppleEventManager.shared().currentAppleEvent
    let sessionEnding = event?.attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason)) != nil
    sender.windows.forEach { $0.orderOut(nil) }
    GroupsBridge.shared.closeForQuit(within: sessionEnding ? 5 : 100) {
      sender.reply(toApplicationShouldTerminate: true)
    }
    return .terminateLater
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
