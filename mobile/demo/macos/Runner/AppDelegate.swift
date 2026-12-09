import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  // Quitting is how a desktop app ends (a phone's is killed): the groups
  // leave and save first, the app answering meanwhile (terminateLater),
  // and it quits once they have.
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    GroupsBridge.shared.closeForQuit { sender.reply(toApplicationShouldTerminate: true) }
    return .terminateLater
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
