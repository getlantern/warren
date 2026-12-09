import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:image_picker/image_picker.dart';
import 'package:share_plus/share_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'groups.dart';
import 'theme.dart';

/// One group's posts and photos, and a composer.
class ChatScreen extends StatefulWidget {
  const ChatScreen({super.key, required this.api, required this.group, this.historyPending = false});
  final Groups api;
  final GroupInfo group;
  final bool historyPending; // joined, but no member answered the first sync yet

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final text = TextEditingController();
  final scroll = ScrollController();
  List<Message> messages = [];
  Map<String, Member> members = {};
  // By author and file ID, as the binding stores them: two authors may
  // announce one ID, each with a key and meta of their own.
  final files = <String, Future<String>>{}; // author/file → its fetched path
  final failedAt = <String, DateTime>{}; // author/file → when its last fetch failed
  StreamSubscription<GroupEvent>? sub;
  bool sending = false;
  bool ending = false; // a restore's end under way
  late bool restoring = widget.group.restoring;
  late bool historyPending = widget.historyPending;
  bool get blocked => restoring || historyPending; // nothing posted yet

  Groups get api => widget.api;
  String get gid => widget.group.id;

  @override
  void initState() {
    super.initState();
    _loadHistoryGate();
    refresh();
    sub = api.events.where((e) => e.group == gid).listen((e) {
      if (e.kind == 'save-failed') {
        _note('Couldn\'t save: nothing more is sent until it can.');
      }
      refresh();
    });
  }

  @override
  void dispose() {
    sub?.cancel();
    text.dispose();
    scroll.dispose();
    super.dispose();
  }

  Future<void>? _running;
  bool _again = false;

  /// Reloads the messages and members, one reload at a time (each updates
  /// the saved arrival order, which a reload running alongside would read
  /// stale): one asked for meanwhile runs once more after.
  Future<void> refresh() {
    if (_running != null) {
      _again = true;
      return _running!;
    }
    _running = () async {
      do {
        _again = false;
        await _reload();
      } while (_again && mounted);
      _running = null;
    }();
    return _running!;
  }

  Future<void> _reload() async {
    try {
      final ms = await api.messages(gid);
      final mem = {for (final m in await api.members(gid)) m.key: m};
      final ordered = await _arrivalOrder(ms);
      if (!mounted) return;
      final grew = ordered.length > messages.length;
      setState(() {
        messages = ordered;
        members = mem;
      });
      if (grew) _toEnd();
    } on GroupsError catch (e) {
      _note(e.message);
    }
  }

  int _claimed = 0; // the highest own seq claimed, listed or not
  final _pending = <String>{}; // claims whose post or share is under way

  /// Claims the place of this device's next entry, now, before it's
  /// listed (Messages may list it only a tick later, in one batch with what
  /// a sync brought meanwhile, which would put it after them), returning
  /// its key: the next seq past both what's listed and what was claimed
  /// before (a post sent a moment ago may not be listed yet).
  Future<String> _claimNext() async {
    await refresh(); // after what's known: the first load may not have run
    final me = widget.group.me;
    var last = _claimed;
    for (final m in messages) {
      if (m.author == me && m.seq > last) last = m.seq;
    }
    _claimed = last + 1;
    final prefs = await SharedPreferences.getInstance();
    final key = 'order:$gid';
    final order = prefs.getStringList(key) ?? [for (final m in messages) '${m.author}/${m.seq}'];
    final next = '$me/$_claimed';
    _pending.add(next);
    await prefs.setStringList(key, [...order.where((k) => k != next), next]); // at the end, even if a stale claim had it
    return next;
  }

  /// Gives back a claim whose entry was never made (its post failed).
  Future<void> _unclaim(String claim) async {
    _pending.remove(claim);
    final prefs = await SharedPreferences.getInstance();
    final key = 'order:$gid';
    await prefs.setStringList(key, (prefs.getStringList(key) ?? []).where((k) => k != claim).toList());
    final seq = int.parse(claim.split('/').last);
    if (_claimed == seq) _claimed = seq - 1;
  }

  /// ms in the order this device first saw them: Messages lists them
  /// author by author, and entries carry no time, so a chat keeps its own
  /// order (saved per group): those seen before where they were, new ones
  /// after, in the order Messages gives them.
  Future<List<Message>> _arrivalOrder(List<Message> ms) async {
    final prefs = await SharedPreferences.getInstance();
    final key = 'order:$gid';
    final byKey = {for (final m in ms) '${m.author}/${m.seq}': m};
    // Kept: what's listed, and this screen's claims under way or made but not
    // listed yet. A claim left by a post that never was (the app killed
    // mid-post) goes.
    final order = (prefs.getStringList(key) ?? []).where((k) => byKey.containsKey(k) || _pending.contains(k)).toList();
    _pending.removeWhere(byKey.containsKey); // listed now: placed
    final known = order.toSet();
    order.addAll(byKey.keys.where((k) => !known.contains(k)));
    await prefs.setStringList(key, order);
    return [for (final k in order) if (byKey[k] != null) byKey[k]!];
  }

  void _toEnd() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (scroll.hasClients) {
        scroll.animateTo(scroll.position.maxScrollExtent,
            duration: const Duration(milliseconds: 320), curve: Curves.easeOutCubic);
      }
    });
  }

  void _note(String msg) {
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> send() async {
    final t = text.text.trim();
    if (t.isEmpty || sending || blocked) return; // Enter while one's under way: not twice
    setState(() => sending = true);
    String? claim;
    try {
      claim = await _claimNext();
      final held = await api.post(gid, t);
      claim = null;
      // Only what was sent: a draft typed while it went stays.
      if (mounted && text.text.trim() == t) text.clear();
      if (held) _note('Held: it goes out once the group may post again.');
      await refresh();
    } catch (e) {
      _note(e is GroupsError ? e.message : '$e');
    } finally {
      if (claim != null) await _unclaim(claim);
      if (mounted) setState(() => sending = false);
    }
  }

  Future<void> sharePhoto() async {
    if (sending || blocked) return;
    setState(() => sending = true);
    String? claim;
    try {
      // Android may kill the app while the gallery is open: the group is
      // kept, for HomeScreen to share a photo picked then (retrieveLostData).
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(pickingKey, gid);
      final picked = await ImagePicker().pickImage(source: ImageSource.gallery, maxWidth: 2400, imageQuality: 88);
      await prefs.remove(pickingKey);
      if (picked == null || !mounted) return;
      // The macOS picker ignores maxWidth and imageQuality.
      var path = picked.path, name = picked.name;
      if (Platform.isMacOS) {
        final shrunk = await api.shrink(path);
        if (shrunk != path) {
          path = shrunk;
          name = name.replaceFirst(RegExp(r'\.[^.]*$'), '') + shrunk.substring(shrunk.lastIndexOf('.'));
        }
      }
      final ({String id, bool queued}) shared;
      try {
        claim = await _claimNext();
        shared = await api.share(gid, path, name: name, type: mimeOf(name));
      } finally {
        if (path != picked.path) File(path).delete().ignore(); // the shrunk copy: the binding stored its own
      }
      claim = null;
      if (shared.queued) _note('Held: it goes out once the group may post again.');
      await refresh();
    } catch (e) {
      _note(e is GroupsError ? e.message : 'Couldn\'t share it: $e'); // denied photo access, say
    } finally {
      if (claim != null) await _unclaim(claim);
      if (mounted) setState(() => sending = false);
    }
  }

  Future<void> invite() async {
    try {
      final link = await api.invite(gid);
      if (!mounted) return;
      await showModalBottomSheet(
        context: context,
        builder: (context) => _InviteSheet(link: link, group: widget.group.name),
      );
    } on GroupsError catch (e) {
      _note(e.message);
    }
  }

  /// A photo's fetch, kept while it's under way or done. One that failed
  /// stays failed for retryAfter, then the next build tries again: not at
  /// every build, each a connection to its author, whom a member lets call
  /// three times a minute.
  Future<String> _fetch(String author, String id) {
    final key = '$author/$id';
    final failed = failedAt[key];
    if (failed != null && DateTime.now().difference(failed) >= retryAfter) {
      files.remove(key);
      failedAt.remove(key);
    }
    return files.putIfAbsent(key, () {
      return api.fetch(gid, author, id).catchError((Object e, StackTrace st) {
        failedAt[key] = DateTime.now();
        return Future<String>.error(e, st);
      });
    });
  }

  static const retryAfter = Duration(seconds: 30);

  void showMembers() {
    // In the binding's order: by role (owner, admin, member, mirror), then name.
    showModalBottomSheet(context: context, builder: (context) => _MembersSheet(members: members.values.toList()));
  }

  /// Ends the restore once a sync has caught this device up: ending it
  /// without one could sign again at numbers it signed before (a fork).
  Future<void> endRestore() async {
    if (ending) return;
    setState(() => ending = true);
    try {
      await api.sync(gid);
      await api.endRestore(gid);
      if (mounted) setState(() => restoring = false);
      await refresh();
    } on GroupsError catch (e) {
      _note('Not caught up yet: ${e.message}');
    } finally {
      if (mounted) setState(() => ending = false);
    }
  }

  Future<void> syncNow() async {
    try {
      await api.sync(gid);
    } on GroupsError catch (e) {
      _note(e.message); // one member unreachable fails it, though another may have answered
    }
    if (historyPending && await historyIn(api, gid)) await _setHistoryPending(false);
    await refresh();
  }

  /// The history gate is kept per group, so leaving the chat or
  /// restarting the app doesn't lift it before a member has answered.
  Future<void> _loadHistoryGate() async {
    final prefs = await SharedPreferences.getInstance();
    if (widget.historyPending) await prefs.setBool(historyKey(gid), true);
    final pending = prefs.getBool(historyKey(gid)) ?? false;
    if (mounted && pending != historyPending) setState(() => historyPending = pending);
  }

  Future<void> _setHistoryPending(bool pending) async {
    final prefs = await SharedPreferences.getInstance();
    pending ? await prefs.setBool(historyKey(gid), true) : await prefs.remove(historyKey(gid));
    if (mounted) setState(() => historyPending = pending);
  }

  @override
  Widget build(BuildContext context) {
    final me = widget.group.me;
    return Scaffold(
      appBar: AppBar(
        title: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(widget.group.name),
          Text('${members.length} in the burrow', style: Burrow.mono(11)),
        ]),
        actions: [
          IconButton(tooltip: 'Sync now', onPressed: syncNow, icon: const Icon(Icons.sync)),
          IconButton(tooltip: 'Members', onPressed: showMembers, icon: const Icon(Icons.people_outline)),
          IconButton(tooltip: 'Invite', onPressed: invite, icon: const Icon(Icons.person_add_alt)),
        ],
      ),
      body: BurrowBackground(
        glow: const Alignment(0.9, -1),
        child: Column(children: [
          if (restoring) _RestoringBanner(onCaughtUp: ending ? null : endRestore),
          if (!restoring && historyPending)
            _Banner(
              text: 'Waiting for the group\'s history before you post here.',
              action: 'Try again',
              onAction: syncNow,
            ),
          Expanded(
            child: messages.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(40),
                      child: Text('Quiet down here. Say something, or invite someone in.',
                          textAlign: TextAlign.center, style: Burrow.body(16, color: Burrow.dust)),
                    ),
                  )
                : ListView.builder(
                    controller: scroll,
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
                    itemCount: messages.length,
                    itemBuilder: (context, i) {
                      final m = messages[i];
                      final mine = m.author == me;
                      final first = i == 0 || messages[i - 1].author != m.author;
                      return _Bubble(
                        key: ValueKey('${m.author}/${m.seq}'),
                        message: m,
                        mine: mine,
                        author: first && !mine ? (members[m.author]?.name ?? short(m.author)) : null,
                        image: m.file != null && m.file!.isImage ? _fetch(m.author, m.file!.id) : null,
                      );
                    },
                  ),
          ),
          _Composer(controller: text, busy: sending || blocked, onSend: send, onPhoto: sharePhoto),
        ]),
      ),
    );
  }
}

class _Bubble extends StatelessWidget {
  const _Bubble({super.key, required this.message, required this.mine, this.author, this.image});
  final Message message;
  final bool mine;
  final String? author;
  final Future<String>? image;

  @override
  Widget build(BuildContext context) {
    final f = message.file;
    final Widget content;
    if (image != null) {
      content = ClipRRect(
        borderRadius: BorderRadius.circular(12),
        child: FutureBuilder<String>(
          future: image,
          builder: (context, snap) {
            if (snap.hasData) {
              // Decoded at the bubble's size, not the photo's: a received one
              // may be 48 megapixels, ~190 MB decoded whole.
              final px = (240 * MediaQuery.devicePixelRatioOf(context)).round();
              return Image.file(
                File(snap.data!),
                width: 240,
                cacheWidth: px,
                fit: BoxFit.cover,
                // Fetched whole but not an image this device can show (an
                // unsupported format, a damaged file): said, not blank.
                errorBuilder: (context, error, stack) => Container(
                  width: 240,
                  height: 120,
                  color: Burrow.loam,
                  alignment: Alignment.center,
                  child: Text('can\'t show this photo', style: Burrow.mono(12, color: Burrow.ember)),
                ),
              );
            }
            return Container(
              width: 240,
              height: 160,
              color: Burrow.loam,
              alignment: Alignment.center,
              child: snap.hasError
                  ? Text('couldn\'t fetch', style: Burrow.mono(12, color: Burrow.ember))
                  : const CircularProgressIndicator(strokeWidth: 2, color: Burrow.lantern),
            );
          },
        ),
      );
    } else if (f != null) {
      content = Row(mainAxisSize: MainAxisSize.min, children: [
        const Icon(Icons.insert_drive_file_outlined, size: 18, color: Burrow.dust),
        const SizedBox(width: 8),
        Flexible(child: Text('${f.name} · ${(f.size / 1024).toStringAsFixed(0)} KB', style: Burrow.body(15))),
      ]);
    } else {
      content = Text(message.text ?? '', style: Burrow.body(16, color: mine ? Burrow.loam : Burrow.parchment));
    }
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0.92, end: 1),
      duration: const Duration(milliseconds: 260),
      curve: Curves.easeOutBack,
      builder: (context, s, child) => Transform.scale(
        scale: s,
        alignment: mine ? Alignment.bottomRight : Alignment.bottomLeft,
        child: child,
      ),
      child: Align(
        alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
        child: Padding(
          padding: EdgeInsets.only(top: author != null ? 14 : 4, left: mine ? 56 : 0, right: mine ? 0 : 56),
          child: Column(
            crossAxisAlignment: mine ? CrossAxisAlignment.end : CrossAxisAlignment.start,
            children: [
              if (author != null)
                Padding(
                  padding: const EdgeInsets.only(left: 6, bottom: 4),
                  child: Text(author!, style: Burrow.mono(12, color: Burrow.ember)),
                ),
              Container(
                padding: image != null ? const EdgeInsets.all(5) : const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                decoration: BoxDecoration(
                  color: mine && image == null ? Burrow.lantern : Burrow.soil,
                  borderRadius: BorderRadius.only(
                    topLeft: const Radius.circular(18),
                    topRight: const Radius.circular(18),
                    bottomLeft: Radius.circular(mine ? 18 : 4),
                    bottomRight: Radius.circular(mine ? 4 : 18),
                  ),
                  border: mine && image == null ? null : Border.all(color: Burrow.root),
                ),
                child: content,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The group a photo is being picked for, kept while the gallery is open.
const pickingKey = 'picking';

/// Where a group's history gate is kept: set when a join's first sync
/// reached no member, cleared once one has answered.
String historyKey(String gid) => 'history-pending:$gid';

/// Whether a member has answered this device in group gid: one it has
/// been seen by (a session completed), whose logs came across then. A
/// sync of every member fails if any is unreachable, so this, not its
/// error, tells whether the history is in.
Future<bool> historyIn(Groups api, String gid) async {
  try {
    return (await api.members(gid)).any((m) => !m.me && m.lastSeen != null);
  } on GroupsError catch (_) {
    return false;
  }
}

/// Shown while the group restores: this device signs nothing until it's
/// caught up with what it signed before (its saved state may be older).
class _RestoringBanner extends StatelessWidget {
  const _RestoringBanner({required this.onCaughtUp});
  final VoidCallback? onCaughtUp; // null while one is under way

  @override
  Widget build(BuildContext context) => _Banner(
        text: 'Restoring: catching up before you can post here.',
        action: 'I\'m caught up',
        onAction: onCaughtUp,
      );
}

/// A note above the chat, with one action.
class _Banner extends StatelessWidget {
  const _Banner({required this.text, required this.action, required this.onAction});
  final String text, action;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.fromLTRB(16, 8, 16, 0),
      padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
      decoration: BoxDecoration(
        color: Burrow.soil,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: Burrow.ember.withValues(alpha: 0.6)),
      ),
      child: Row(children: [
        Expanded(child: Text(text, style: Burrow.body(14, color: Burrow.dust))),
        TextButton(onPressed: onAction, child: Text(action, style: Burrow.body(14, color: Burrow.lantern))),
      ]),
    );
  }
}

class _Composer extends StatelessWidget {
  const _Composer({required this.controller, required this.busy, required this.onSend, required this.onPhoto});
  final TextEditingController controller;
  final bool busy;
  final VoidCallback onSend, onPhoto;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
      decoration: const BoxDecoration(
        color: Burrow.loam,
        border: Border(top: BorderSide(color: Burrow.root)),
      ),
      child: SafeArea(
        top: false,
        child: Row(children: [
          IconButton(
            tooltip: 'Share a photo',
            onPressed: busy ? null : onPhoto,
            icon: const Icon(Icons.add_photo_alternate_outlined, color: Burrow.lantern),
          ),
          Expanded(
            child: TextField(
              controller: controller,
              minLines: 1,
              maxLines: 5,
              textCapitalization: TextCapitalization.sentences,
              style: Burrow.body(16),
              decoration: const InputDecoration(hintText: 'Say something'),
              onSubmitted: (_) => onSend(),
            ),
          ),
          const SizedBox(width: 8),
          IconButton.filled(
            tooltip: 'Send',
            onPressed: busy ? null : onSend,
            style: IconButton.styleFrom(backgroundColor: Burrow.lantern, foregroundColor: Burrow.loam),
            icon: busy
                ? const SizedBox(height: 18, width: 18, child: CircularProgressIndicator(strokeWidth: 2, color: Burrow.loam))
                : const Icon(Icons.arrow_upward),
          ),
        ]),
      ),
    );
  }
}

class _InviteSheet extends StatelessWidget {
  const _InviteSheet({required this.link, required this.group});
  final String link, group;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(24, 0, 24, 32),
      child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('Invite to $group', style: Burrow.display(26)),
        const SizedBox(height: 8),
        Text('One person, for a day. Send it however you like: the link is the key.',
            style: Burrow.body(15, color: Burrow.dust)),
        const SizedBox(height: 18),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: Burrow.loam,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: Burrow.root),
          ),
          child: SelectableText(link, style: Burrow.mono(12, color: Burrow.parchment), maxLines: 4),
        ),
        const SizedBox(height: 18),
        Row(children: [
          Expanded(
            child: OutlinedButton(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: link));
                Navigator.pop(context);
                ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Invite copied')));
              },
              child: const Text('Copy'),
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: FilledButton(
              onPressed: () => SharePlus.instance.share(ShareParams(text: link, subject: 'Join $group on Warren')),
              child: const Text('Share'),
            ),
          ),
        ]),
      ]),
    );
  }
}

class _MembersSheet extends StatelessWidget {
  const _MembersSheet({required this.members});
  final List<Member> members;

  @override
  Widget build(BuildContext context) {
    return ListView(
      shrinkWrap: true,
      padding: const EdgeInsets.fromLTRB(24, 0, 24, 32),
      children: [
        Text('In the burrow', style: Burrow.display(26)),
        const SizedBox(height: 14),
        for (final m in members)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Row(children: [
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(m.me ? '${m.name} (you)' : m.name, style: Burrow.body(17, weight: FontWeight.w600)),
                  Text('${m.role} · ${short(m.key)}', style: Burrow.mono(12)),
                ]),
              ),
              Text(
                m.me ? 'here' : (m.lastSeen == null ? 'not seen yet' : _ago(m.lastSeen!)),
                style: Burrow.mono(12, color: m.me || m.lastSeen != null ? Burrow.lantern : Burrow.dust),
              ),
            ]),
          ),
      ],
    );
  }
}

String _ago(DateTime t) {
  final d = DateTime.now().difference(t);
  if (d.inMinutes < 1) return 'just now';
  if (d.inHours < 1) return '${d.inMinutes}m ago';
  if (d.inDays < 1) return '${d.inHours}h ago';
  return '${d.inDays}d ago';
}
