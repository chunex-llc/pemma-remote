// Pemma Support: the words and the small pure logic of the salon-facing windows.
// No imports of the app on purpose, so `flutter test test/pemma_test.dart` runs it without the Rust bridge.

import 'dart:math' show Rectangle;

const String kPemmaProductName = 'Pemma Support';
const String kPemmaHomeSentence =
    'Pemma staff can connect to this PC to help when the salon asks. '
    'There is nothing to set up or do here.';
const String kPemmaBannerSentence = 'Pemma Support is connected';
const String kPemmaAboutTitle = 'Pemma Support remote screen';
const String kPemmaAboutBasedOn =
    'Based on RustDesk, Copyright © 2026 Purslane Tech Pte. Ltd. '
    'Licensed under the GNU Affero General Public License v3.0.';
const String kPemmaSourceUrl = 'https://github.com/chunex-llc/pemma-remote';
const String kPemmaLicenceUrl =
    'https://github.com/chunex-llc/pemma-remote/blob/main/LICENCE';

/// "m:ss", or "h:mm:ss" from an hour on. Never negative.
String formatElapsed(Duration elapsed) {
  final total = elapsed.isNegative ? 0 : elapsed.inSeconds;
  final hours = total ~/ 3600;
  final minutes = (total % 3600) ~/ 60;
  final seconds = total % 60;
  final ss = seconds.toString().padLeft(2, '0');
  if (hours > 0) {
    return '$hours:${minutes.toString().padLeft(2, '0')}:$ss';
  }
  return '$minutes:$ss';
}

/// What the banner shows, from how many sessions are open and when it began.
/// A session is open while at least one connection is; the clock starts at the first one.
class BannerState {
  DateTime? _since;

  /// Call whenever the number of open connections is known. Returns the elapsed time while a
  /// session is open, and null when none is (the banner is then not shown).
  Duration? update(int openConnections, DateTime now) {
    if (openConnections <= 0) {
      _since = null;
      return null;
    }
    _since ??= now;
    return now.difference(_since!);
  }
}

/// The title of a window. About is a window of its own, so the program's start-up (which looks a
/// window up by its title) can bring an open About to the front instead of opening a second one.
String pemmaWindowTitle(bool about) =>
    about ? '$kPemmaProductName - About' : kPemmaProductName;

/// Whether most of the banner is on some screen. If not (it was dragged away, or a monitor was
/// unplugged) it is put back at the top of the screen.
bool bannerIsOnScreen(Rectangle<double> banner, List<Rectangle<double>> screens) {
  final area = banner.width * banner.height;
  if (area <= 0) return false;
  for (final screen in screens) {
    final overlap = banner.intersection(screen);
    if (overlap != null && overlap.width * overlap.height >= area / 2) {
      return true;
    }
  }
  return false;
}
