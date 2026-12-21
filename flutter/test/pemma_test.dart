import 'dart:math' show Rectangle;

import 'package:flutter_test/flutter_test.dart';
import 'dart:convert' show base64;

import 'package:flutter_hbb/models/rustdesk_terminal.dart';
import 'package:flutter_hbb/models/terminal_viewer_permission.dart';
import 'package:flutter_hbb/pemma/pemma_logic.dart';

void main() {
  test('elapsed time reads m:ss, then h:mm:ss', () {
    expect(formatElapsed(Duration.zero), '0:00');
    expect(formatElapsed(const Duration(seconds: 9)), '0:09');
    expect(formatElapsed(const Duration(minutes: 3, seconds: 21)), '3:21');
    expect(formatElapsed(const Duration(minutes: 59, seconds: 59)), '59:59');
    expect(formatElapsed(const Duration(hours: 1, minutes: 2, seconds: 3)), '1:02:03');
    expect(formatElapsed(const Duration(seconds: -5)), '0:00');
  });

  test('the banner clock starts with the first connection and resets when none is open', () {
    final state = BannerState();
    final t0 = DateTime(2026, 1, 1, 9, 0, 0);
    expect(state.update(0, t0), isNull, reason: 'no session, no banner');
    expect(state.update(1, t0), Duration.zero);
    expect(state.update(1, t0.add(const Duration(seconds: 65))), const Duration(seconds: 65));
    // A second connection (file transfer, terminal) does not restart the clock.
    expect(state.update(2, t0.add(const Duration(seconds: 70))), const Duration(seconds: 70));
    expect(state.update(0, t0.add(const Duration(seconds: 80))), isNull);
    // The next session starts from zero.
    final t1 = t0.add(const Duration(minutes: 10));
    expect(state.update(1, t1), Duration.zero);
  });

  test('the words are the ones the salon is promised', () {
    expect(kPemmaBannerSentence, 'Pemma Support is connected');
    expect(kPemmaAboutBasedOn, contains('Based on RustDesk'));
    expect(kPemmaAboutBasedOn, contains('Purslane Tech Pte. Ltd.'));
    expect(kPemmaAboutBasedOn, contains('GNU Affero General Public License v3.0'));
    expect(kPemmaSourceUrl, 'https://github.com/chunex-llc/pemma-remote');
    for (final text in [kPemmaHomeSentence, kPemmaBannerSentence, kPemmaAboutTitle]) {
      expect(text.toLowerCase(), isNot(contains('rustdesk')));
    }
  });

  test('About is a window of its own, with its own title', () {
    expect(pemmaWindowTitle(false), 'Pemma Support');
    expect(pemmaWindowTitle(true), 'Pemma Support - About');
  });

  test('the banner is on screen when most of it is on a screen', () {
    const screen = Rectangle<double>(0, 0, 1920, 1080);
    const second = Rectangle<double>(1920, 0, 1280, 1024);
    bool on(double x, double y, [List<Rectangle<double>> s = const [screen]]) =>
        bannerIsOnScreen(Rectangle<double>(x, y, 420, 64), s);
    expect(on(750, 0), isTrue);
    expect(on(-100, 10), isTrue, reason: 'a corner off the edge is still mostly on');
    expect(on(-300, 10), isFalse, reason: 'dragged off the left');
    expect(on(750, 1060), isFalse, reason: 'dragged off the bottom');
    expect(on(5000, 5000), isFalse);
    expect(on(2000, 10, const [screen, second]), isTrue, reason: 'on the second screen');
    expect(on(2000, 10), isFalse, reason: 'that screen is unplugged');
    expect(on(750, 0, const []), isFalse);
  });

  test('the viewer window is titled with the salon PC\'s name, and says Pemma Support before it knows', () {
    expect(pemmaViewerWindowTitle('Front desk PC'), 'Pemma Support \u2014 Front desk PC');
    expect(pemmaViewerWindowTitle('  Front desk  '), 'Pemma Support \u2014 Front desk');
    expect(pemmaViewerWindowTitle(''), 'Pemma Support');
    expect(kPemmaViewerPlaceholderName.toLowerCase(), isNot(contains('rs_')));
  });

  test('a name the host reports is made safe before it is shown', () {
    expect(pemmaSafeName('Front\ndesk\tPC'), 'Front desk PC');
    expect(pemmaSafeName('A\u202eB\u0000C\u2028D'), 'A B C D');
    expect(pemmaSafeName('  \u200b  '), '');
    expect(pemmaSafeName('x' * 200).length, kPemmaViewerNameMax);
    expect(pemmaViewerWindowTitle('Front\ndesk'), 'Pemma Support \u2014 Front desk');
    expect(pemmaViewerWindowTitle('\u202e\u0007'), 'Pemma Support');
  });

  test('only a Remote link is handled as one', () {
    expect(isPemmaViewerLink('pemma-remote://view?v=1'), isTrue);
    expect(isPemmaViewerLink('PEMMA-REMOTE://view?v=1'), isTrue);
    expect(isPemmaViewerLink('rustdesk://connection/new/123'), isFalse);
    expect(isPemmaViewerLink('https://pemma.com'), isFalse);
    expect(isPemmaViewerLink(''), isFalse);
    expect(isPemmaViewerLink(null), isFalse);
  });

  test('what the program answers to "open this link" is a session id or a sentence', () {
    final ok = parsePemmaOpened('ok:rs_abc');
    expect(ok.id, 'rs_abc');
    expect(ok.error, '');
    final refused = parsePemmaOpened('error:This Remote link is not valid. Start Remote in again from Pemma.');
    expect(refused.id, '');
    expect(refused.error, startsWith('This Remote link is not valid'));
    // Nothing to open.
    expect(parsePemmaOpened('error:').error, '');
    expect(parsePemmaOpened('error:').id, '');
    expect(parsePemmaOpened('what').error, isNotEmpty);
  });

  test('the viewer\'s words never name the old product', () {
    for (final text in [kPemmaViewerOpening, kPemmaViewerClose, kPemmaViewerPlaceholderName]) {
      expect(text.toLowerCase(), isNot(contains('rustdesk')));
    }
  });

  test('a host\'s shell writes the staff clipboard only while "Share clipboard" is on, with no prompt and nothing saved', () async {
    for (final shared in [false, true]) {
      final written = <String>[];
      final blocked = <String>[];
      final terminal = RustDeskTerminal(
        maxLines: 100,
        clipboardWritePermission: () => pemmaViewerTerminalClipboardPermission(shared),
        onClipboardWrite: (text) async {
          written.add(text);
          return true;
        },
        onClipboardWriteBlocked: blocked.add,
      );
      terminal.write('\x1b]52;c;${base64.encode('copied by the host'.codeUnits)}\x07');
      await Future<void>.delayed(Duration.zero);
      expect(written, shared ? ['copied by the host'] : isEmpty, reason: 'shared: $shared');
      // Never a request for consent (which would offer to save "allow" for every later session).
      expect(blocked, isEmpty, reason: 'shared: $shared');
    }
    expect(pemmaViewerTerminalClipboardPermission(false), TerminalClipboardWritePermission.denied);
    expect(pemmaViewerTerminalClipboardPermission(true), TerminalClipboardWritePermission.allowed);
  });
}
