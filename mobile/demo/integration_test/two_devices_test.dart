// The app's binding, across the real platform channels and the Go
// library, against a groupdemo device on the same machine through a local
// router: tool/e2e.sh runs the router and the other device, and passes
// the router (SEEDS) and the other device's invite (LINK).
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path_provider/path_provider.dart';
import 'package:warren_groups/groups.dart';

const seeds = String.fromEnvironment('SEEDS');
const link = String.fromEnvironment('LINK');

// A 1x1 PNG, then padding, for a file of several pieces.
final photo = [
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
  0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
  0x4e, 0x44, 0xae, 0x42, 0x60, 0x82, ...List.filled(200000, 0x2a),
];

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('a phone joins, posts, shares a photo, and hears back', (tester) async {
    expect(seeds, isNotEmpty, reason: 'run through tool/e2e.sh');
    final api = Groups();
    final support = await getApplicationSupportDirectory();
    final dir = Directory('${support.path}/e2e-${DateTime.now().millisecondsSinceEpoch}');
    await api.open(dir: dir.path, seeds: seeds);

    final gid = await api.join(link, 'Phone');
    // ignore: avoid_print
    print('E2E joined $gid');
    await api.post(gid, 'hello from the phone');
    final file = File('${dir.path}/beach.png')..writeAsBytesSync(photo);
    final id = (await api.share(gid, file.path, name: 'beach.png', type: 'image/png')).id;
    // ignore: avoid_print
    print('E2E shared $id');

    // The other device answers once it sees the post; sync rather than wait
    // out the round (each sync is a connection, three a minute: not often).
    String? reply;
    for (var i = 0; i < 12 && reply == null; i++) {
      await Future<void>.delayed(const Duration(seconds: 10));
      try {
        await api.sync(gid);
      } on GroupsError catch (_) {}
      for (final m in await api.messages(gid)) {
        if (m.text == 'hello from the cli') reply = m.author;
      }
    }
    expect(reply, isNotNull, reason: 'the other device\'s reply never arrived');
    final names = {for (final m in await api.members(gid)) m.key: m.name};
    expect(names[reply], 'Owner');
    // ignore: avoid_print
    print('E2E heard back');
    await api.close();
  }, timeout: const Timeout(Duration(minutes: 5)));
}
