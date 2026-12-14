import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:warren_groups/groups.dart';
import 'package:warren_groups/main.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('warren/groups');
  final calls = <MethodCall>[];

  // An AppState whose groups are open, as after setup.
  AppState opened() {
    final s = AppState(Groups())..open = true;
    s.seeds = '';
    s.name = 'ann';
    return s;
  }

  setUp(() {
    calls.clear();
    SharedPreferences.setMockInitialValues({});
  });

  test('switching reopens the groups with the new choice, and saves it', () async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return null;
    });
    final s = opened();
    await s.setPortMap(true);
    expect(calls.map((c) => c.method), ['close', 'open']);
    expect((calls[1].arguments as Map)['portMap'], true);
    expect(s.open, true, reason: 'stays on the home screen');
    expect(s.reopening, false);
    expect((await SharedPreferences.getInstance()).getBool('portmap'), true);
  });

  test('a switch during a reopen is ignored: one at a time', () async {
    final release = Completer<void>();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      if (call.method == 'open') await release.future;
      return null;
    });
    final s = opened();
    final first = s.setPortMap(true);
    await Future<void>.delayed(Duration.zero);
    expect(s.reopening, true);
    await s.setPortMap(false); // ignored while reopening
    release.complete();
    await first;
    expect(s.portMap, true);
    expect(calls.where((c) => c.method == 'open').length, 1);
  });

  test('a close that fails is said once the groups are back; already closed is not', () async {
    for (final (code, warns) in [('unknown', true), ('closed', false)]) {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'close') throw PlatformException(code: code, message: '$code: saving group ab failed');
        return null;
      });
      final s = opened();
      await s.setPortMap(true);
      expect(s.open, true);
      expect(s.reopenWarning != null, warns, reason: code);
    }
  });

  test('a reopen that fails goes back to setup, with its error', () async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      if (call.method == 'open') throw PlatformException(code: 'unreachable', message: 'unreachable: no bootstrap answered');
      return null;
    });
    final s = opened();
    await s.setPortMap(true);
    expect(s.open, false);
    expect(s.error, contains('no bootstrap answered'));
    expect(s.reopening, false);
  });
}

