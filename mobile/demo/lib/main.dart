import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:image_picker/image_picker.dart';
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'chat.dart';
import 'groups.dart';
import 'theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const WarrenApp());
}

/// The app's state: the binding, whether it's open, and the settings it
/// was opened with (its bootstrap nodes, this person's name).
class AppState extends ChangeNotifier {
  AppState(this.api);
  final Groups api;
  bool open = false;
  String seeds = '';
  String name = '';
  String? error;

  /// Whether to ask the router to forward this device's port: a choice,
  /// since it opens a port to the internet. Only macOS offers it.
  bool portMap = false;

  /// Set while setPortMap closes and reopens the groups: the home screen
  /// stays, and its switch waits.
  bool reopening = false;
  bool pendingPortMap = false; // the choice being reopened with, shown meanwhile

  /// What closing the groups for a reopen reported, if it failed (a save,
  /// say): the reopen goes on, but the person hears changes may be lost.
  String? reopenWarning;
  String _dir = '';

  static const _seedsKey = 'seeds', _nameKey = 'name', _versionKey = 'prefs-version', _portMapKey = 'portmap';

  /// Whether the last connect failed for want of a name, not the bootstrap.
  bool nameMissing = false;

  Future<void> load() async {
    final prefs = await SharedPreferences.getInstance();
    // Saved only when the person set one: otherwise this build's default,
    // so a later build's BOOTSTRAP takes.
    // Builds before this one saved even the default as a choice: dropped
    // once, so this build's default takes; a bootstrap saved since is the
    // person's own.
    if ((prefs.getInt(_versionKey) ?? 0) < 2) {
      await prefs.remove(_seedsKey);
      await prefs.setInt(_versionKey, 2);
    }
    seeds = prefs.getString(_seedsKey) ?? '';
    name = prefs.getString(_nameKey) ?? '';
    portMap = Platform.isMacOS && (prefs.getBool(_portMapKey) ?? false);
    if (name.isNotEmpty) await connect(seeds.isEmpty ? defaultBootstrap : seeds, name);
    notifyListeners();
  }

  Future<void> connect(String seeds, String name) async {
    // A name, which load needs to reconnect at the next start. An empty
    // bootstrap is this build's default.
    if (seeds.isEmpty) seeds = defaultBootstrap;
    nameMissing = name.isEmpty;
    if (name.isEmpty) {
      error = 'Give a name: it\'s what others see.';
      notifyListeners();
      return;
    }
    error = null;
    notifyListeners();
    var opened = false;
    try {
      final dir = await getApplicationSupportDirectory();
      _dir = '${dir.path}/groups';
      final pm = portMap; // what this open asks for: saved as such
      await api.open(dir: _dir, seeds: seeds, portMap: pm);
      opened = true;
      portMap = pm;
      final prefs = await SharedPreferences.getInstance();
      // As opened, from setup's switch too. Unsaved, the next launch would
      // start otherwise (it could open a port switched off): said on the
      // home screen, under the switch.
      reopenWarning = null;
      if (!await prefs.setBool(_portMapKey, pm)) {
        reopenWarning = 'Couldn\'t save this choice: the next launch may start with the port '
            '${pm ? 'closed' : 'open'}, until you switch it again.';
      }
      if (seeds == defaultBootstrap) {
        await prefs.remove(_seedsKey);
        seeds = '';
      } else {
        await prefs.setString(_seedsKey, seeds);
      }
      await prefs.setString(_nameKey, name);
      this.seeds = seeds;
      this.name = name;
      open = true;
    } on GroupsError catch (e) {
      error = e.message;
    } catch (e) {
      error = '$e'; // storage, say: not the binding's, but the screen must hear it
    }
    if (!open && opened) {
      try {
        await api.close(); // so a retry opens with its own settings, not these
      } catch (_) {}
    }
    notifyListeners();
  }

  /// Turns port mapping on or off from the home screen, saved. The binding
  /// fixes it for a client's life, so the groups are closed and opened
  /// again, in place: the home screen stays (showing it), and only a reopen
  /// that fails goes back to setup, with its error. One at a time.
  Future<void> setPortMap(bool on) async {
    if (reopening || on == portMap || !open) return;
    reopening = true;
    pendingPortMap = on;
    reopenWarning = null;
    notifyListeners();
    try {
      try {
        await api.close();
      } on GroupsError catch (e) {
        // Already closed is nothing; anything else (a save that failed) is
        // said once the groups are back.
        if (e.code != 'closed') reopenWarning = 'Closing your groups reported: ${e.message}. Recent changes may not be saved.';
      } catch (e) {
        reopenWarning = 'Closing your groups reported: $e. Recent changes may not be saved.';
      }
      try {
        await api.open(dir: _dir, seeds: seeds.isEmpty ? defaultBootstrap : seeds, portMap: on);
        portMap = on; // what the groups now run with
        // Unsaved, this run has it but the next launch starts as before:
        // said, since that could reopen a port switched off.
        var saved = false;
        try {
          final prefs = await SharedPreferences.getInstance();
          saved = await prefs.setBool(_portMapKey, on);
        } catch (_) {}
        if (!saved) {
          final note = 'Couldn\'t save this choice: the next launch starts with the port ${on ? 'closed' : 'open'}, '
              'as before, until you switch it again.';
          reopenWarning = reopenWarning == null ? note : '$reopenWarning $note';
        }
      } on GroupsError catch (e) {
        open = false;
        error = e.message;
      } catch (e) {
        open = false;
        error = '$e';
      }
    } finally {
      reopening = false;
      notifyListeners();
    }
  }
}

class WarrenApp extends StatefulWidget {
  const WarrenApp({super.key});

  @override
  State<WarrenApp> createState() => _WarrenAppState();
}

class _WarrenAppState extends State<WarrenApp> {
  final state = AppState(Groups());
  bool loaded = false;

  @override
  void initState() {
    super.initState();
    state.load().whenComplete(() => setState(() => loaded = true));
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Warren',
      debugShowCheckedModeBanner: false,
      theme: Burrow.theme(),
      home: ListenableBuilder(
        listenable: state,
        builder: (context, _) {
          if (!loaded) return const BurrowBackground(child: SizedBox.expand());
          return state.open ? HomeScreen(state: state) : SetupScreen(state: state);
        },
      ),
    );
  }
}

/// First run: what to be called (and, under Advanced, where to bootstrap).
class SetupScreen extends StatefulWidget {
  const SetupScreen({super.key, required this.state});
  final AppState state;

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

/// The bootstrap nodes a fresh install starts from: the group network's
/// first contacts, which then find the rest. Set at build time
/// (--dart-define=BOOTSTRAP=host:port,...); the default is a groupdemo
/// -router on this machine's port 7000, for trying the app on one machine:
/// the Mac itself from macOS or the iOS simulator, its host (10.0.2.2) from
/// an Android emulator, which reaches that router but not peers the overlay
/// knows at 127.0.0.1 (see the README). A phone needs a real one.
final String defaultBootstrap = const String.fromEnvironment('BOOTSTRAP').isNotEmpty
    ? const String.fromEnvironment('BOOTSTRAP')
    : (Platform.isAndroid ? '10.0.2.2:7000' : '127.0.0.1:7000');

class _SetupScreenState extends State<SetupScreen> {
  late final seeds =
      TextEditingController(text: widget.state.seeds.isEmpty ? defaultBootstrap : widget.state.seeds);
  late final name = TextEditingController(text: widget.state.name);
  bool busy = false;
  // The bootstrap field shown: when the person set one, or connecting
  // failed (the bootstrap the likeliest cause, and the field to fix it).
  late bool advanced = (widget.state.error != null && !widget.state.nameMissing) ||
      (widget.state.seeds.isNotEmpty && widget.state.seeds != defaultBootstrap);

  Future<void> connect() async {
    setState(() => busy = true);
    await widget.state.connect(seeds.text.trim(), name.text.trim());
    if (mounted) {
      setState(() {
        busy = false;
        if (widget.state.error != null && !widget.state.nameMissing) advanced = true;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: BurrowBackground(
        child: SafeArea(
          child: ListView(
            padding: const EdgeInsets.fromLTRB(28, 56, 28, 28),
            children: [
              Reveal(child: Text('warren', style: Burrow.mono(13, color: Burrow.lantern))),
              const SizedBox(height: 10),
              Reveal(
                delay: const Duration(milliseconds: 80),
                child: Text('Groups that live underground.', style: Burrow.display(44)),
              ),
              const SizedBox(height: 16),
              Reveal(
                delay: const Duration(milliseconds: 160),
                child: Text(
                  'No servers hold your messages. Devices find each other through '
                  'the burrow, then talk directly, end to end.',
                  style: Burrow.body(16, color: Burrow.dust),
                ),
              ),
              const SizedBox(height: 40),
              Reveal(
                delay: const Duration(milliseconds: 240),
                child: TextField(
                  controller: name,
                  textCapitalization: TextCapitalization.words,
                  style: Burrow.body(16),
                  decoration: const InputDecoration(labelText: 'Your name', hintText: 'What others see'),
                ),
              ),
              const SizedBox(height: 6),
              Reveal(
                delay: const Duration(milliseconds: 300),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    onPressed: () => setState(() => advanced = !advanced),
                    icon: Icon(advanced ? Icons.expand_less : Icons.expand_more, color: Burrow.dust, size: 18),
                    label: Text('Advanced', style: Burrow.body(14, color: Burrow.dust)),
                  ),
                ),
              ),
              if (advanced) ...[
                TextField(
                  controller: seeds,
                  keyboardType: TextInputType.url,
                  autocorrect: false,
                  style: Burrow.mono(15, color: Burrow.parchment),
                  decoration: const InputDecoration(labelText: 'Bootstrap nodes', hintText: 'host:port, host:port'),
                ),
                const SizedBox(height: 6),
                Text('Where this device first finds the group network; it finds the rest from there.',
                    style: Burrow.body(13, color: Burrow.dust)),
                if (Platform.isAndroid && seeds.text == '10.0.2.2:7000') ...[
                  const SizedBox(height: 6),
                  Text('On an emulator this reaches a router on your computer, but not the devices it knows at '
                      '127.0.0.1: run them on your computer\'s LAN address (see the README).',
                      style: Burrow.body(13, color: Burrow.ember)),
                ],
              ],
              if (Platform.isMacOS) ...[
                // Not under Advanced: it opens a port to the internet, so it's
                // in sight whenever it's on.
                const SizedBox(height: 14),
                _PortMapSwitch(
                    value: widget.state.portMap,
                    onChanged: busy ? null : (v) => setState(() => widget.state.portMap = v),
                    status: '',
                    setup: true),
              ],
              if (widget.state.error != null) ...[
                const SizedBox(height: 14),
                Text(widget.state.error!, style: Burrow.body(14, color: Burrow.ember)),
              ],
              const SizedBox(height: 28),
              Reveal(
                delay: const Duration(milliseconds: 360),
                child: FilledButton(
                  onPressed: busy ? null : connect,
                  child: busy
                      ? const SizedBox(
                          height: 20, width: 20, child: CircularProgressIndicator(strokeWidth: 2, color: Burrow.loam))
                      : const Text('Light the lantern'),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The groups this device is in.
class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.state});
  final AppState state;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

/// The switch for asking the router to forward this device's port, with
/// what it forwards once it does.
class _PortMapSwitch extends StatelessWidget {
  const _PortMapSwitch(
      {required this.value,
      required this.onChanged,
      required this.status,
      this.reopening = false,
      this.unanswered = false,
      this.setup = false,
      this.warning});
  final bool value;
  final ValueChanged<bool>? onChanged; // null while reopening
  final String status;
  final bool reopening; // the groups being reopened with the new choice
  final bool unanswered; // asked a minute ago, and no router has answered
  final bool setup; // on the setup screen: nothing is asking yet
  final String? warning; // what a reopen's close reported

  @override
  Widget build(BuildContext context) {
    // One control to a screen reader: the title and its state with the switch.
    return MergeSemantics(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text('Open a port on my router', style: Burrow.body(14, color: Burrow.parchment)),
              const SizedBox(height: 2),
              Text(
                reopening
                    ? 'Reopening your groups\u2026'
                    : !value
                        ? 'Lets strangers reach this Mac, so it can route for the group network (UPnP or NAT-PMP).'
                        : setup
                            ? 'Will ask the router when you connect.'
                            : status.isNotEmpty
                                ? 'Forwarded: $status'
                                : unanswered
                                    ? 'No router has answered yet: its UPnP or NAT-PMP may be off. Still asking.'
                                    : 'Asking the router\u2026',
                style: value && status.isNotEmpty && !setup
                    ? Burrow.mono(12, color: Burrow.lantern)
                    : Burrow.body(12, color: Burrow.dust),
              ),
            ]),
          ),
          Switch(value: value, onChanged: onChanged, activeTrackColor: Burrow.lantern),
        ]),
        if (warning != null) ...[
          const SizedBox(height: 6),
          Text(warning!, style: Burrow.body(12, color: Burrow.ember)),
        ],
      ]),
    );
  }
}

/// What the greeting adds for a device promoted, or trying to be.
String _roleNote(String role) => switch (role) {
      'trying' => ' · trying to route',
      'router' => ' · routing for the overlay',
      _ => '',
    };

class _HomeScreenState extends State<HomeScreen> {
  List<GroupInfo> groups = [];
  List<String> loadErrors = [];
  String role = 'read-only';
  String mapping = ''; // the router's forward, if any (macOS)
  int acting = 0; // creates and joins under way
  DateTime? askedAt; // when port mapping was last turned on, for the "no router answered" note
  StreamSubscription<GroupEvent>? sub;
  Timer? roleTimer;

  Groups get api => widget.state.api;

  @override
  void initState() {
    super.initState();
    refresh(quiet: true);
    sub = api.events.listen((e) {
      if (e.kind == 'members') refresh(quiet: true);
    });
    if (Platform.isAndroid) _recoverPick();
    // Only macOS promotes (Options.Promote); a phone's role never changes.
    if (Platform.isMacOS) roleTimer = Timer.periodic(const Duration(seconds: 30), (_) => _readRole());
    if (widget.state.portMap) askedAt = DateTime.now(); // on from before: asking since now
  }

  /// Promotion moves on its own clock (minutes), so it's polled, not
  /// pushed.
  Future<void> _readRole() async {
    try {
      final r = await api.role();
      final m = await api.portMapping();
      _noteMapping(m);
      // Rebuilt while still waiting on a router too, for its minute's note.
      if (mounted && (r != role || m != mapping || (widget.state.portMap && m.isEmpty))) {
        setState(() {
          role = r;
          mapping = m;
        });
      }
    } on GroupsError catch (_) {} // closing
  }

  /// Restarts the "no router answered" minute: a forward that was there and
  /// went (a lease lapsed, a router rebooted) is asked for afresh, not
  /// never answered.
  void _noteMapping(String m) {
    if (m.isNotEmpty) {
      askedAt = null;
    } else if (mapping.isNotEmpty || (widget.state.portMap && askedAt == null)) {
      askedAt = DateTime.now();
    }
  }

  /// Shares a photo picked while Android killed the app (the gallery open),
  /// into the group it was picked for.
  Future<void> _recoverPick() async {
    final prefs = await SharedPreferences.getInstance();
    final gid = prefs.getString(pickingKey);
    if (gid == null) return;
    await prefs.remove(pickingKey);
    try {
      final lost = await ImagePicker().retrieveLostData();
      final file = lost.file;
      if (lost.isEmpty || file == null) return;
      await api.share(gid, file.path, name: file.name, type: mimeOf(file.name));
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Shared the photo you picked')));
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Couldn\'t share the photo you picked: $e')));
    }
  }

  @override
  void dispose() {
    sub?.cancel();
    roleTimer?.cancel();
    super.dispose();
  }

  /// Reads the groups again. A quiet one (an event's, the timer's, a
  /// pull's) shrugs off the groups being closed for a moment, a port-map
  /// switch reopening them; create and join need the list, so theirs
  /// throws.
  Future<void> refresh({bool quiet = false}) async {
    final List<GroupInfo> gs;
    final List<String> errs;
    final String r, m;
    try {
      gs = await api.groups();
      errs = await api.loadErrors();
      r = await api.role();
      m = Platform.isMacOS ? await api.portMapping() : '';
      _noteMapping(m);
    } on GroupsError catch (_) {
      if (!quiet) {
        rethrow;
      }
      return; // closed for a moment: a port-mapping switch reopening
    }
    if (mounted) {
      setState(() {
        groups = gs;
        loadErrors = errs;
        role = r;
        mapping = m;
      });
    }
  }

  /// Runs a create or join, the port-map switch waiting meanwhile: a
  /// reopen would close the groups under it.
  Future<void> _acting(Future<void> Function() f) async {
    if (widget.state.reopening) return; // flipped while its dialog was up
    setState(() => acting++);
    try {
      await f();
    } finally {
      if (mounted) {
        setState(() => acting--);
      }
    }
  }

  Future<void> create() async {
    final name = await _ask(context, title: 'Dig a new burrow', label: 'Group name', action: 'Create');
    if (name == null || name.isEmpty || !mounted) return;
    await _acting(() => _guard(context, () async {
          final id = await api.create(name);
          await refresh();
          if (mounted) _openChat(groups.firstWhere((g) => g.id == id));
        }));
  }

  Future<void> join() async {
    final clip = await Clipboard.getData('text/plain');
    final start = (clip?.text ?? '').startsWith('warren-invite:') ? clip!.text!.trim() : '';
    if (!mounted) return;
    final link = await _ask(context,
        title: 'Join through an invite', label: 'Invite link', action: 'Join', initial: start, mono: true);
    if (link == null || link.isEmpty) return;
    if (!mounted) return;
    await _acting(() => _guard(context, () async {
      final id = await api.join(link, widget.state.name);
      // Gated from the moment the membership is saved: killed during the
      // sync below, the group reopens gated, not open to posts.
      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(historyKey(id), true);
      // The group's history first, so what's said here comes after it (a
      // chat orders entries as they arrive: they carry no time). If no
      // member answers yet, the chat waits for it before taking posts.
      try {
        await api.sync(id);
      } on GroupsError catch (_) {} // one unreachable member fails it: the members tell
      final caughtUp = await historyIn(api, id);
      if (caughtUp) await prefs.remove(historyKey(id));
      await refresh();
      if (mounted) _openChat(groups.firstWhere((g) => g.id == id), historyPending: !caughtUp);
    }, busy: 'Finding the burrow…'));
  }

  Future<void> _openChat(GroupInfo g, {bool historyPending = false}) async {
    await Navigator.of(context)
        .push(MaterialPageRoute(builder: (_) => ChatScreen(api: api, group: g, historyPending: historyPending)));
    await refresh(quiet: true); // a restore ended there, say
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: BurrowBackground(
        child: SafeArea(
          child: RefreshIndicator(
            color: Burrow.lantern,
            backgroundColor: Burrow.soil,
            onRefresh: () => refresh(quiet: true),
            child: ListView(
              padding: const EdgeInsets.fromLTRB(24, 32, 24, 120),
              children: [
                Reveal(
                  child: Text('hello, ${widget.state.name.toLowerCase()}${_roleNote(role)}',
                      style: Burrow.mono(13, color: Burrow.lantern)),
                ),
                if (Platform.isMacOS) ...[
                  const SizedBox(height: 10),
                  Reveal(
                    delay: const Duration(milliseconds: 30),
                    child: _PortMapSwitch(
                      value: widget.state.reopening ? widget.state.pendingPortMap : widget.state.portMap,
                      status: widget.state.reopening ? '' : mapping,
                      reopening: widget.state.reopening,
                      warning: widget.state.reopenWarning,
                      unanswered: mapping.isEmpty &&
                          askedAt != null &&
                          DateTime.now().difference(askedAt!) > const Duration(minutes: 1),
                      onChanged: widget.state.reopening || acting > 0
                          ? null
                          : (v) async {
                              setState(() {
                                mapping = '';
                                askedAt = v ? DateTime.now() : null;
                              });
                              await widget.state.setPortMap(v);
                              refresh(quiet: true);
                            },
                    ),
                  ),
                ],
                const SizedBox(height: 8),
                Reveal(delay: const Duration(milliseconds: 60), child: Text('Your burrows', style: Burrow.display(38))),
                const SizedBox(height: 28),
                if (loadErrors.isNotEmpty)
                  Reveal(
                    delay: const Duration(milliseconds: 100),
                    child: Container(
                      margin: const EdgeInsets.only(bottom: 16),
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: Burrow.soil,
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: Burrow.ember.withValues(alpha: 0.6)),
                      ),
                      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Text(
                            loadErrors.length == 1
                                ? 'A group couldn\'t be opened. It\'s kept, and tried again next time.'
                                : '${loadErrors.length} groups couldn\'t be opened. They\'re kept, and tried again next time.',
                            style: Burrow.body(14, color: Burrow.parchment)),
                        const SizedBox(height: 6),
                        for (final e in loadErrors) Text(e, style: Burrow.mono(11, color: Burrow.dust)),
                      ]),
                    ),
                  ),
                if (groups.isEmpty && loadErrors.isEmpty)
                  Reveal(
                    delay: const Duration(milliseconds: 120),
                    child: Text('None yet. Dig one, or join through an invite someone sends you.',
                        style: Burrow.body(16, color: Burrow.dust)),
                  ),
                for (final (i, g) in groups.indexed)
                  Reveal(
                    delay: Duration(milliseconds: 120 + 60 * i),
                    child: _GroupTile(group: g, onTap: widget.state.reopening ? null : () => _openChat(g)),
                  ),
              ],
            ),
          ),
        ),
      ),
      bottomNavigationBar: SafeArea(
        minimum: const EdgeInsets.fromLTRB(24, 0, 24, 16),
        child: Row(children: [
          Expanded(child: OutlinedButton(onPressed: widget.state.reopening ? null : join, child: const Text('Join'))),
          const SizedBox(width: 12),
          Expanded(
              child: FilledButton(onPressed: widget.state.reopening ? null : create, child: const Text('New group'))),
        ]),
      ),
    );
  }
}

class _GroupTile extends StatelessWidget {
  const _GroupTile({required this.group, required this.onTap});
  final GroupInfo group;
  final VoidCallback? onTap; // null while the groups reopen

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Material(
        color: Burrow.soil.withValues(alpha: 0.85),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18), side: const BorderSide(color: Burrow.root)),
        child: InkWell(
          borderRadius: BorderRadius.circular(18),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Row(children: [
              Container(
                width: 46,
                height: 46,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: RadialGradient(colors: [Burrow.lantern, Burrow.ember.withValues(alpha: 0.85)]),
                ),
                alignment: Alignment.center,
                child: Text(group.name.isEmpty ? '?' : group.name.characters.first.toUpperCase(),
                    style: Burrow.display(22, color: Burrow.loam)),
              ),
              const SizedBox(width: 16),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(group.name, style: Burrow.display(20)),
                  const SizedBox(height: 4),
                  Text(group.restoring ? 'restoring…' : short(group.id), style: Burrow.mono(12)),
                ]),
              ),
              const Icon(Icons.chevron_right, color: Burrow.dust),
            ]),
          ),
        ),
      ),
    );
  }
}

/// Asks for one line of text.
Future<String?> _ask(BuildContext context,
    {required String title, required String label, required String action, String initial = '', bool mono = false}) {
  final c = TextEditingController(text: initial);
  return showDialog<String>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: TextField(
        controller: c,
        autofocus: true,
        autocorrect: !mono,
        enableSuggestions: !mono,
        keyboardType: mono ? TextInputType.url : TextInputType.text,
        maxLines: mono ? 3 : 1,
        style: mono ? Burrow.mono(13, color: Burrow.parchment) : Burrow.body(16),
        decoration: InputDecoration(labelText: label),
        onSubmitted: (v) => Navigator.pop(context, v.trim()),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text('Cancel', style: Burrow.body(15, color: Burrow.dust))),
        FilledButton(onPressed: () => Navigator.pop(context, c.text.trim()), child: Text(action)),
      ],
    ),
  );
}

/// Runs f, showing a busy note while it runs and its error if it fails.
Future<void> _guard(BuildContext context, Future<void> Function() f, {String? busy}) async {
  final messenger = ScaffoldMessenger.of(context);
  if (busy != null) messenger.showSnackBar(SnackBar(content: Text(busy), duration: const Duration(minutes: 3)));
  try {
    await f();
    messenger.hideCurrentSnackBar();
  } on GroupsError catch (e) {
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(SnackBar(content: Text(e.message)));
  }
}
