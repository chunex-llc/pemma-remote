import 'package:flutter_test/flutter_test.dart';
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
}
