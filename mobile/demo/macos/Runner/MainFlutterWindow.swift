import Cocoa
import FlutterMacOS
import Groups

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    GroupsBridge.shared.attach(flutterViewController.registrar(forPlugin: "WarrenGroups").messenger)

    super.awakeFromNib()
  }
}

// The same bridge as the iOS app's (ios/Runner/AppDelegate.swift), over
// FlutterMacOS: the two can't share a file without a project of their own.
// GroupsBridge bridges the Go binding (mobile/groups) to Dart: a method
// channel for calls, an event channel for its Listener. Calls block, so
// they run on a queue of their own, results handed back on the main one.
final class GroupsBridge: NSObject, FlutterStreamHandler, GroupsListenerProtocol {
  static let shared = GroupsBridge() // the window's life is the app's
  private let calls = DispatchQueue(label: "warren.groups.calls", attributes: .concurrent)
  private let lock = NSLock() // guards client
  // open and close, one at a time, for their whole transition: a second
  // open (Dart restarted while one was under way) must find the first's
  // client, and an open after close must wait for Dir to be let go.
  private let lifecycle = NSLock()
  private var client: GroupsClient?
  private var quitting = false // guarded by lock: closeForQuit ran
  private var sink: FlutterEventSink?

  func attach(_ messenger: FlutterBinaryMessenger) {
    FlutterMethodChannel(name: "warren/groups", binaryMessenger: messenger)
      .setMethodCallHandler { [weak self] call, result in
        guard let self else { return }
        self.calls.async {
          do {
            let value = try self.handle(call)
            DispatchQueue.main.async { result(value) }
          } catch {
            let msg = (error as NSError).localizedDescription
            DispatchQueue.main.async {
              result(FlutterError(code: GroupsErrCode(msg), message: msg, details: nil))
            }
          }
        }
      }
    FlutterEventChannel(name: "warren/groups/events", binaryMessenger: messenger)
      .setStreamHandler(self)
  }

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    sink = events
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    sink = nil
    return nil
  }

  func onEvent(_ kind: String?, group: String?, author: String?, seq: Int64) {
    let event: [String: Any] = ["kind": kind ?? "", "group": group ?? "", "author": author ?? "", "seq": seq]
    DispatchQueue.main.async { [weak self] in self?.sink?(event) }
  }

  // closeForQuit closes the client, if open, before the app exits, waiting
  // at most a few seconds (an open under way holds lifecycle until it's
  // done) so quitting never hangs; no open starts after it.
  func closeForQuit() {
    lock.lock()
    quitting = true
    lock.unlock()
    let done = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
      self.lifecycle.lock()
      defer { self.lifecycle.unlock() }
      self.lock.lock()
      let c = self.client
      self.client = nil
      self.lock.unlock()
      try? c?.close()
      done.signal()
    }
    _ = done.wait(timeout: .now() + 5)
  }

  private func current() -> GroupsClient? {
    lock.lock()
    defer { lock.unlock() }
    return client
  }

  private func handle(_ call: FlutterMethodCall) throws -> Any? {
    let args = call.arguments as? [String: Any] ?? [:]
    func s(_ key: String) -> String { args[key] as? String ?? "" }
    func n(_ key: String) -> Int64 { (args[key] as? NSNumber)?.int64Value ?? 0 }
    if call.method == "open" {
      lifecycle.lock()
      defer { lifecycle.unlock() }
      if current() != nil { return nil }
      lock.lock()
      let quit = quitting
      lock.unlock()
      if quit { throw bridgeError("closed: quitting") }
      excludeFromBackup(s("dir"))
      guard let opts = GroupsNewOptions(s("dir")) else { throw bridgeError("invalid: no options") }
      opts.seeds = s("seeds")
      opts.community = s("community")
      // A desktop routes for the overlay once it shows it's reachable:
      // what promotion is for (a phone's traffic and battery are dearer).
      opts.promote = true
      let c = try checked { GroupsOpen(opts, self, $0) }
      lock.lock()
      client = c
      lock.unlock()
      return nil
    }
    if call.method == "shrink" { return shrinkImage(s("path")) }
    guard let c = current() else { throw bridgeError("closed: not open") }
    switch call.method {
    case "close":
      lifecycle.lock()
      defer { lifecycle.unlock() }
      guard current() === c else { return nil } // closed already
      defer { // even if close reports a failed save: the client is closed either way
        lock.lock()
        client = nil
        lock.unlock()
      }
      try c.close() // Dir let go before another open may run
      return nil
    case "groups": return c.groups()
    case "loadErrors": return c.loadErrors()
    case "role": return c.role()
    case "create": return try checked { c.create(s("name"), error: $0) }
    case "join": return try checked { c.join(s("link"), name: s("name"), error: $0) }
    case "invite": return try checked { c.invite(s("group"), uses: n("uses"), ttlSeconds: n("ttlSeconds"), error: $0) }
    case "post":
      var queued: ObjCBool = false
      try c.post(s("group"), text: s("text"), queued: &queued)
      return queued.boolValue
    case "share":
      let shared = try c.share(s("group"), path: s("path"), meta: s("meta")) // nullable: imported as throwing
      return ["id": shared.id_, "queued": shared.queued]
    case "members": return try checked { c.members(s("group"), error: $0) }
    case "messages": return try checked { c.messages(s("group"), error: $0) }
    case "fetch": return try checked { c.fetch(s("group"), author: s("author"), fileID: s("file"), error: $0) }
    case "forget":
      try c.forget(s("group"), author: s("author"), fileID: s("file"))
      return nil
    case "sync":
      try c.sync(s("group"))
      return nil
    case "endRestore":
      try c.endRestore(s("group"))
      return nil
    default:
      throw bridgeError("invalid: no method \(call.method)")
    }
  }

  // shrinkImage is the macOS picker's missing maxWidth and imageQuality: a
  // still image over 2400px on its longer side is scaled to that, decoded
  // straight to the size (ImageIO's thumbnail), turned upright by its EXIF
  // orientation and keeping its colour profile; a JPEG, or a PNG if it has
  // transparency. Anything else (animated, smaller, unreadable) comes back
  // as is.
  private func shrinkImage(_ path: String) -> String {
    let maxSide = 2400
    let url = URL(fileURLWithPath: path)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil), CGImageSourceGetCount(src) == 1,
          let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
          let w = props[kCGImagePropertyPixelWidth] as? Int, let h = props[kCGImagePropertyPixelHeight] as? Int,
          max(w, h) > maxSide else { return path }
    let opts: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceCreateThumbnailWithTransform: true,
      kCGImageSourceThumbnailMaxPixelSize: maxSide,
    ]
    guard let thumb = CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary) else { return path }
    let alpha = (props[kCGImagePropertyHasAlpha] as? Bool) ?? false
    let type = alpha ? "public.png" : "public.jpeg"
    let out = (NSTemporaryDirectory() as NSString).appendingPathComponent(UUID().uuidString + (alpha ? ".png" : ".jpg"))
    guard let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: out) as CFURL, type as CFString, 1, nil)
    else { return path }
    CGImageDestinationAddImage(dest, thumb, [kCGImageDestinationLossyCompressionQuality: 0.88] as CFDictionary)
    return CGImageDestinationFinalize(dest) ? out : path
  }

  // excludeFromBackup keeps the groups directory out of iCloud and device
  // backups (and transfers): it holds this device's signing keys, and a
  // copy restored on another phone would sign as it, forking its logs.
  private func excludeFromBackup(_ dir: String) {
    try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    var url = URL(fileURLWithPath: dir, isDirectory: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? url.setResourceValues(values)
  }

  // checked runs a binding method that reports its error through a pointer
  // (gomobile's object-returning methods, which Swift doesn't import as
  // throwing), throwing it.
  private func checked<T>(_ f: (NSErrorPointer) -> T) throws -> T {
    var err: NSError?
    let v = f(&err)
    if let err { throw err }
    return v
  }

  private func bridgeError(_ msg: String) -> NSError {
    NSError(domain: "warren.groups", code: 1, userInfo: [NSLocalizedDescriptionKey: msg])
  }
}
