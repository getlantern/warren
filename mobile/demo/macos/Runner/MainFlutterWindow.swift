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

  // closeForQuit closes the client, if open, before the app exits.
  func closeForQuit() {
    lifecycle.lock()
    defer { lifecycle.unlock() }
    lock.lock()
    let c = client
    client = nil
    lock.unlock()
    try? c?.close()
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
  // photo over 2400px a side becomes a JPEG at that size, written beside
  // the temporary files; anything else (or unreadable) comes back as is.
  private func shrinkImage(_ path: String) -> String {
    let maxSide = 2400.0
    guard let img = NSImage(contentsOfFile: path),
          let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return path }
    let w = Double(cg.width), h = Double(cg.height)
    if max(w, h) <= maxSide { return path }
    let scale = maxSide / max(w, h)
    let size = NSSize(width: (w * scale).rounded(), height: (h * scale).rounded())
    guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width), pixelsHigh: Int(size.height),
                                     bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                     colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return path }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    NSImage(cgImage: cg, size: size).draw(in: NSRect(origin: .zero, size: size))
    NSGraphicsContext.restoreGraphicsState()
    guard let jpeg = rep.representation(using: .jpeg, properties: [.compressionFactor: 0.88]) else { return path }
    let out = (NSTemporaryDirectory() as NSString).appendingPathComponent(UUID().uuidString + ".jpg")
    do { try jpeg.write(to: URL(fileURLWithPath: out)) } catch { return path }
    return out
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
