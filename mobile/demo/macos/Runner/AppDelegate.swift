import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  // Quitting is how a desktop app ends (a phone's is killed): the groups
  // leave and save first.
  override func applicationWillTerminate(_ notification: Notification) {
    GroupsBridge.shared.closeForQuit()
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
