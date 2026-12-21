// Pemma Support: the words and the small pure logic of the salon-facing windows.
// No imports of the app on purpose, so `flutter test test/pemma_test.dart` runs it without the Rust bridge.

import 'dart:math' show Rectangle;

const String kPemmaProductName = 'Pemma Support';

/// Whether this process is the staff viewer (a `--view` start, or a window it made). The viewer
/// window's title and tab labels use [kPemmaViewerTitle], which says the salon PC's name once the
/// host has reported it.
bool kPemmaViewerMode = false;
String kPemmaViewerTitle = kPemmaProductName;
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

/// The longest salon PC name shown.
const int kPemmaViewerNameMax = 60;

/// A name the host reported, made safe to show: control characters (and the line and paragraph
/// separators, and the characters that reorder text) removed, spaces collapsed, cut to
/// [kPemmaViewerNameMax] characters. The host chooses this text, so the viewer does not trust it.
String pemmaSafeName(String name) {
  final buffer = StringBuffer();
  for (final rune in name.runes) {
    final control = rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        rune == 0x2028 ||
        rune == 0x2029 ||
        (rune >= 0x200b && rune <= 0x200f) ||
        (rune >= 0x202a && rune <= 0x202e) ||
        (rune >= 0x2066 && rune <= 0x2069) ||
        rune == 0xfeff;
    buffer.writeCharCode(control ? 0x20 : rune);
  }
  final collapsed = buffer.toString().split(' ').where((p) => p.isNotEmpty).join(' ');
  final runes = collapsed.runes.toList();
  return runes.length <= kPemmaViewerNameMax
      ? collapsed
      : String.fromCharCodes(runes.take(kPemmaViewerNameMax));
}

/// The title of the viewer's window: "Pemma Support — <salon PC name as the host reports it>", the
/// name made safe by [pemmaSafeName].
String pemmaViewerWindowTitle(String hostName) {
  final name = pemmaSafeName(hostName);
  return name.isEmpty ? kPemmaProductName : '$kPemmaProductName \u2014 $name';
}

/// What the viewer's window and tabs call the remote PC before it has said its name.
const String kPemmaViewerPlaceholderName = 'Salon PC';

/// Whether a link that reached the program (macOS opens the app for a link) is one for the viewer.
/// Only these are handled; anything else is ignored.
bool isPemmaViewerLink(String? link) {
  if (link == null) return false;
  final head = 'pemma-remote://';
  return link.length >= head.length &&
      link.substring(0, head.length).toLowerCase() == head;
}

/// Splits what the program answers to "open this link" (`ok:<session id>`, `error:<sentence>`).
/// Returns (session id, sentence); one of them is empty.
({String id, String error}) parsePemmaOpened(String answer) {
  if (answer.startsWith('ok:')) return (id: answer.substring(3), error: '');
  if (answer.startsWith('error:')) return (id: '', error: answer.substring(6));
  return (id: '', error: 'Could not open this link.');
}

/// The words of the viewer's small windows.
const String kPemmaViewerOpening = 'Opening the remote screen\u2026';
const String kPemmaViewerClose = 'Close';
