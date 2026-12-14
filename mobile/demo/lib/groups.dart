// Groups is the app's view of the Go binding (mobile/groups), reached over
// platform channels: MainActivity.kt and AppDelegate.swift bridge them.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';

/// A group this device is in.
class GroupInfo {
  GroupInfo({required this.id, required this.name, required this.me, required this.restoring});
  final String id;
  final String name;
  final String me; // this device's member key in it
  final bool restoring;

  factory GroupInfo.fromJson(Map<String, dynamic> j) =>
      GroupInfo(id: j['id'], name: j['name'], me: j['me'], restoring: j['restoring'] ?? false);
}

/// One member of a group.
class Member {
  Member({required this.key, required this.name, required this.role, required this.me, this.lastSeen});
  final String key;
  final String name;
  final String role;
  final bool me;
  final DateTime? lastSeen;

  factory Member.fromJson(Map<String, dynamic> j) => Member(
        key: j['key'],
        name: j['name'],
        role: j['role'],
        me: j['me'] ?? false,
        lastSeen: (j['lastSeen'] ?? 0) == 0 ? null : DateTime.fromMillisecondsSinceEpoch(j['lastSeen']),
      );
}

/// A shared file, as a message carries it.
class SharedFile {
  SharedFile({required this.id, required this.size, required this.name, required this.type});
  final String id;
  final int size;
  final String name;
  final String type;

  bool get isImage => type.startsWith('image/');

  factory SharedFile.fromJson(Map<String, dynamic> j) {
    // meta is what the sharer attached: this app writes {"name","type"}.
    var name = '', type = '';
    try {
      final m = jsonDecode(j['meta'] ?? '');
      if (m is Map) {
        name = m['name'] ?? '';
        type = m['type'] ?? '';
      } else {
        name = j['meta'] ?? ''; // a bare name that parses as JSON (2024, true)
      }
    } catch (_) {
      name = j['meta'] ?? '';
    }
    // A sharer that sent only a name (groupdemo does): its type from that.
    return SharedFile(id: j['id'], size: j['size'] ?? 0, name: name, type: type.isEmpty ? mimeOf(name) : type);
  }
}

/// A file's type from its name's extension.
String mimeOf(String name) {
  final ext = name.split('.').last.toLowerCase();
  return switch (ext) {
    'jpg' || 'jpeg' => 'image/jpeg',
    'png' => 'image/png',
    'gif' => 'image/gif',
    'heic' => 'image/heic',
    'webp' => 'image/webp',
    _ => 'application/octet-stream',
  };
}

/// A post or a shared file in a group's logs.
class Message {
  Message({required this.author, required this.seq, this.text, this.file});
  final String author;
  final int seq;
  final String? text;
  final SharedFile? file;

  factory Message.fromJson(Map<String, dynamic> j) => Message(
        author: j['author'],
        seq: j['seq'],
        text: j['kind'] == 'post' ? (j['text'] ?? '') : null,
        file: j['kind'] == 'file' && j['file'] != null ? SharedFile.fromJson(j['file']) : null,
      );
}

/// Something that changed in a group: "message", "members", "withdrawn"
/// or "save-failed".
class GroupEvent {
  GroupEvent(this.kind, this.group, this.author, this.seq);
  final String kind, group, author;
  final int seq;
}

/// An error from the binding, with its stable code (closed, timeout,
/// dir_in_use, not_found, invalid, ...).
class GroupsError implements Exception {
  GroupsError(this.code, this.message);
  final String code;
  final String message;

  @override
  String toString() => message;
}

class Groups {
  Groups({MethodChannel? calls, EventChannel? events})
      : _calls = calls ?? const MethodChannel('warren/groups'),
        _events = events ?? const EventChannel('warren/groups/events');

  final MethodChannel _calls;
  final EventChannel _events;
  Stream<GroupEvent>? _stream;

  /// Events from every group, in order.
  Stream<GroupEvent> get events => _stream ??= _events.receiveBroadcastStream().map((e) {
        final m = Map<String, dynamic>.from(e as Map);
        return GroupEvent(m['kind'], m['group'], m['author'], (m['seq'] as num).toInt());
      });

  Future<T?> _call<T>(String method, [Map<String, Object?>? args]) async {
    try {
      return await _calls.invokeMethod<T>(method, args);
    } on PlatformException catch (e) {
      throw GroupsError(e.code, e.message ?? e.code);
    }
  }

  /// Opens the groups in dir. portMap asks the router to forward this
  /// device's port (Options.PortMap; only the macOS bridge acts on it).
  Future<void> open({required String dir, required String seeds, String community = '', bool portMap = false}) =>
      _call('open', {'dir': dir, 'seeds': seeds, 'community': community, 'portMap': portMap});

  Future<void> close() => _call('close');

  Future<List<GroupInfo>> groups() async => _list(await _call<String>('groups'), GroupInfo.fromJson);

  /// The groups Open couldn't start, and why: their state is kept, for a
  /// later Open to try again.
  Future<List<String>> loadErrors() async =>
      (jsonDecode(await _call<String>('loadErrors') ?? '[]') as List).cast<String>();

  /// What this device does for the overlay: "read-only", "trying" (routing,
  /// until strangers show it's reachable) or "router". Only macOS promotes.
  Future<String> role() async => (await _call<String>('role')) ?? 'read-only';

  /// The port the router forwards to this device, as "UPnP 198.51.100.7:6881",
  /// or "" while none is held (or port mapping is off).
  Future<String> portMapping() async => (await _call<String>('portMapping')) ?? '';

  /// On macOS (whose picker ignores maxWidth and imageQuality), a still
  /// image re-encoded in a temporary file: at most 2400px on its longer
  /// side, upright, sRGB, without metadata, a JPEG (a PNG if a pixel is
  /// transparent). An animation, or a file ImageIO doesn't know, comes back
  /// as is; an image it can't read or re-encode throws, rather than go out
  /// whole.
  Future<String> shrink(String path) async => (await _call<String>('shrink', {'path': path})) ?? path;

  Future<String> create(String name) async => (await _call<String>('create', {'name': name}))!;

  Future<String> join(String link, String name) async =>
      (await _call<String>('join', {'link': link, 'name': name}))!;

  Future<String> invite(String group, {int uses = 1, Duration ttl = const Duration(days: 1)}) async =>
      (await _call<String>('invite', {'group': group, 'uses': uses, 'ttlSeconds': ttl.inSeconds}))!;

  /// Posts text, reporting whether it's held rather than sent yet.
  Future<bool> post(String group, String text) async =>
      (await _call<bool>('post', {'group': group, 'text': text})) ?? false;

  /// Shares the file at path, returning its ID and whether its
  /// announcement is held (publishing paused) rather than sent yet.
  Future<({String id, bool queued})> share(String group, String path,
      {required String name, required String type}) async {
    final r = await _call<Map>('share', {
      'group': group,
      'path': path,
      'meta': jsonEncode({'name': name, 'type': type}),
    });
    return (id: r!['id'] as String, queued: r['queued'] == true);
  }

  Future<List<Member>> members(String group) async =>
      _list(await _call<String>('members', {'group': group}), Member.fromJson);

  Future<List<Message>> messages(String group) async =>
      _list(await _call<String>('messages', {'group': group}), Message.fromJson);

  /// Fetches a shared file into the app's storage, returning its path.
  Future<String> fetch(String group, String author, String file) async =>
      (await _call<String>('fetch', {'group': group, 'author': author, 'file': file}))!;

  Future<void> forget(String group, String author, String file) =>
      _call('forget', {'group': group, 'author': author, 'file': file});

  Future<void> sync(String group) => _call('sync', {'group': group});

  /// Lets a restoring group's device sign again, once it has caught up.
  Future<void> endRestore(String group) => _call('endRestore', {'group': group});

  static List<T> _list<T>(String? json, T Function(Map<String, dynamic>) f) =>
      (jsonDecode(json ?? '[]') as List).map((e) => f(Map<String, dynamic>.from(e))).toList();
}
