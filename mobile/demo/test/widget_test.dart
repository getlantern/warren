import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:warren_groups/groups.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('warren/groups');
  final calls = <MethodCall>[];

  void answer(Object? Function(MethodCall) f) {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return f(call);
    });
  }

  setUp(calls.clear);

  test('messages decode posts, files and their meta', () async {
    answer((_) => '[{"kind":"post","author":"aa","seq":1,"text":""},'
        '{"kind":"file","author":"bb","seq":2,"file":{"id":"ff","size":2048,"meta":"{\\"name\\":\\"a.jpg\\",\\"type\\":\\"image/jpeg\\"}"}}]');
    final ms = await Groups().messages('g');
    expect(calls.single.arguments, {'group': 'g'});
    expect(ms[0].text, '');
    expect(ms[0].file, isNull);
    expect(ms[1].text, isNull);
    expect(ms[1].file!.name, 'a.jpg');
    expect(ms[1].file!.isImage, isTrue);
  });

  test('members decode lastSeen, 0 as never', () async {
    answer((_) => '[{"key":"k1","name":"Ann","role":"owner","me":true,"lastSeen":0},'
        '{"key":"k2","name":"Bob","role":"member","me":false,"lastSeen":1700000000000}]');
    final ms = await Groups().members('g');
    expect(ms[0].lastSeen, isNull);
    expect(ms[1].lastSeen, DateTime.fromMillisecondsSinceEpoch(1700000000000));
  });

  test('a binding error carries its code', () async {
    answer((_) => throw PlatformException(code: 'not_found', message: 'not_found: no group g'));
    await expectLater(
      Groups().post('g', 'hi'),
      throwsA(isA<GroupsError>().having((e) => e.code, 'code', 'not_found')),
    );
  });

  test('share sends the name and type as meta, and returns the ID and held flag', () async {
    answer((_) => {'id': 'ff', 'queued': false});
    final shared = await Groups().share('g', '/tmp/a.png', name: 'a.png', type: 'image/png');
    expect(shared.id, 'ff');
    expect(shared.queued, isFalse);
    expect((calls.single.arguments as Map)['meta'], '{"name":"a.png","type":"image/png"}');
  });

  test('a file shared with just a name (groupdemo) gets its type from it', () async {
    answer((_) => '[{"kind":"file","author":"bb","seq":1,"file":{"id":"ff","size":9,"meta":"lantern.png"}}]');
    final f = (await Groups().messages('g')).single.file!;
    expect(f.name, 'lantern.png');
    expect(f.isImage, isTrue);
  });

  test('a bare name that parses as JSON is still the name', () async {
    answer((_) => '[{"kind":"file","author":"bb","seq":1,"file":{"id":"ff","size":9,"meta":"2024"}}]');
    expect((await Groups().messages('g')).single.file!.name, '2024');
  });

  test('open passes the port-mapping choice, off unless asked', () async {
    final seen = <Object?>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'open');
      seen.add((call.arguments as Map)['portMap']);
      return null;
    });
    await Groups().open(dir: '/d', seeds: 's');
    await Groups().open(dir: '/d', seeds: 's', portMap: true);
    expect(seen, [false, true]);
  });

  test('portMapping passes through, empty if none', () async {
    final answers = ['UPnP 198.51.100.7:6881', null];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'portMapping');
      return answers.removeAt(0);
    });
    expect(await Groups().portMapping(), 'UPnP 198.51.100.7:6881');
    expect(await Groups().portMapping(), '');
  });

  test('role passes through, read-only if none', () async {
    final roles = ['router', null];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'role');
      return roles.removeAt(0);
    });
    expect(await Groups().role(), 'router');
    expect(await Groups().role(), 'read-only');
  });

  test('loadErrors decode', () async {
    answer((_) => '["unfinished: app: group ab: never finished"]');
    expect(await Groups().loadErrors(), ['unfinished: app: group ab: never finished']);
  });
}
