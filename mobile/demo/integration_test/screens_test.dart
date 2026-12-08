// Drives the real UI (setup, joining, the chat) against a groupdemo device
// through a local router, pausing at each screen for tool/screens.sh to
// take a simulator screenshot. Not a check: a look.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:warren_groups/main.dart';

const seeds = String.fromEnvironment('SEEDS');
const link = String.fromEnvironment('LINK');

Future<void> shot(WidgetTester tester, String name) async {
  for (var i = 0; i < 20; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  // ignore: avoid_print
  print('SHOT $name');
  for (var i = 0; i < 40; i++) {
    await tester.pump(const Duration(milliseconds: 100)); // the script screenshots now
  }
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('screens', (tester) async {
    SharedPreferences.setMockInitialValues({});
    (await SharedPreferences.getInstance()).clear();
    await tester.pumpWidget(const WarrenApp());
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).at(0), 'Rachel');
    if (seeds.isNotEmpty) {
      // tool/screens.sh's router, not the default's port.
      await tester.tap(find.text('Advanced'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField).at(1), seeds);
    }
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await shot(tester, 'setup');
    await tester.tap(find.text('Light the lantern'));
    for (var i = 0; i < 100 && find.text('Your burrows').evaluate().isEmpty; i++) {
      await tester.pump(const Duration(milliseconds: 200));
    }
    await shot(tester, 'home-empty');
    await tester.tap(find.text('Join'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).last, link);
    await shot(tester, 'join');
    await tester.tap(find.widgetWithText(FilledButton, 'Join'));
    for (var i = 0; i < 600 && find.byIcon(Icons.person_add_alt).evaluate().isEmpty; i++) {
      await tester.pump(const Duration(milliseconds: 200));
    }
    // ignore: avoid_print
    print('JOINED');
    await tester.pumpAndSettle(const Duration(milliseconds: 100), EnginePhase.sendSemanticsUpdate, const Duration(seconds: 5));
    await tester.enterText(find.byType(TextField).last, 'Made it in. The lantern works.');
    await tester.tap(find.byIcon(Icons.arrow_upward));
    for (var i = 0; i < 450; i++) {
      await tester.pump(const Duration(milliseconds: 200)); // the CLI posts and shares meanwhile
    }
    await tester.tap(find.byIcon(Icons.sync));
    for (var i = 0; i < 100; i++) {
      await tester.pump(const Duration(milliseconds: 200));
    }
    await shot(tester, 'chat');
    await tester.tap(find.byIcon(Icons.person_add_alt));
    for (var i = 0; i < 100 && find.text('Copy').evaluate().isEmpty; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    await shot(tester, 'invite');
    await tester.tapAt(const Offset(20, 120));
    await tester.pumpAndSettle();
    await tester.pageBack();
    for (var i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    await shot(tester, 'home');
  }, timeout: const Timeout(Duration(minutes: 6)));
}
