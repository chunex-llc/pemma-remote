// Pemma Support: the staff viewer. The same program, opened with a `pemma-remote://view?...` link
// (a `--view` start on Windows, or the app opened for the link on macOS). It shows the salon PC's
// screen in RustDesk's own remote window, with no address book, ID, password or settings, and the
// toolbar cut down to what the tool is for. Everything the core connects to goes through Pemma
// (`docs/pemma.md`, "The viewer's transport").

import 'dart:async';
import 'dart:ffi' show Bool, DynamicLibrary, DynamicLibraryExtension;
import 'dart:io';

import 'package:desktop_multi_window/desktop_multi_window.dart';
import 'package:flutter/material.dart';
import 'package:get/get.dart';
import 'package:uni_links/uni_links.dart';
import 'package:window_manager/window_manager.dart';

import '../common.dart';
import '../main.dart' show kWindowId;
import '../models/model.dart';
import '../models/platform_model.dart';
import '../utils/multi_window_manager.dart';
import 'pemma_logic.dart';
import 'pemma_views.dart';

const Size kPemmaViewerMessageSize = Size(440, 240);

/// Whether this process is a viewer, asked of the program itself. The windows the viewer makes
/// (the remote screen, file transfer, terminal) start with `multi_window` arguments from the plugin,
/// which is also what a command line could say; only a process that is a viewer takes them.
bool pemmaViewerModeFromProcess() {
  try {
    final lib = isWindows
        ? DynamicLibrary.open('librustdesk.dll')
        : isMacOS
            ? DynamicLibrary.process()
            : null;
    if (lib == null) return false;
    final fn = lib.lookupFunction<Bool Function(), bool Function()>('pemma_viewer_mode');
    return fn();
  } catch (_) {
    return false;
  }
}

/// A link that reached the program as the macOS app was opened for it, if one did.
Future<String?> pemmaInitialViewerLink() async {
  if (!isMacOS) return null;
  try {
    final link = await getInitialLink();
    return isPemmaViewerLink(link) ? link : null;
  } catch (_) {
    return null;
  }
}

/// The viewer's main window: opens the link, makes the remote window, and goes. It is only seen if
/// there is something to say (a link that cannot be opened).
Future<void> runPemmaViewer({String? link}) async {
  kPemmaViewerMode = true;
  final answer = link != null
      ? bind.pemmaViewerOpenLink(link: link)
      : bind.pemmaViewerOpenPending();
  final opened = parsePemmaOpened(answer);
  if (opened.id.isEmpty) {
    final sentence = opened.error.isEmpty
        ? 'This is not a Pemma Remote link. Start Remote in again from Pemma.'
        : opened.error;
    await _showSmallWindow(PemmaViewerMessageView(message: sentence, onClose: () => exit(0)));
    return;
  }
  await _showSmallWindow(const PemmaViewerMessageView(message: kPemmaViewerOpening));
  try {
    await rustDeskWinManager.newRemoteDesktop(opened.id);
  } catch (_) {
    await _showSmallWindow(PemmaViewerMessageView(
        message: 'The remote screen could not be opened.', onClose: () => exit(0)));
    return;
  }
  await windowManager.hide();
  _watchWindows(opened.id);
  if (isMacOS) listenForPemmaViewerLinks();
}

var _listening = false;

/// On a Mac the app is opened for a Remote link, and a link can come while it is running (a viewer
/// is open, or the small window). Each becomes a session of its own, in a window of its own, titled
/// with its own PC's name. Only links of the viewer's scheme are taken; the link is never printed.
void listenForPemmaViewerLinks() {
  if (_listening) return;
  _listening = true;
  uriLinkStream.listen((Uri? uri) async {
    final link = uri?.toString();
    if (!isPemmaViewerLink(link)) return;
    final opened = parsePemmaOpened(bind.pemmaViewerOpenLink(link: link!));
    if (opened.id.isEmpty) {
      // A salon's Mac, or a link that is not valid: a sentence, and nothing connects.
      final sentence = opened.error.isEmpty
          ? 'This is not a Pemma Remote link. Start Remote in again from Pemma.'
          : opened.error;
      // While a viewer is open its other windows must stay: Close only puts this message away.
      await _showSmallWindow(PemmaViewerMessageView(
          message: sentence,
          onClose: () => _watching ? windowManager.hide() : exit(0)));
      return;
    }
    kPemmaViewerMode = true;
    try {
      await rustDeskWinManager.newRemoteDesktop(opened.id);
      _watchWindows(opened.id);
    } catch (_) {}
  }, onError: (_) {});
}

Future<void> _showSmallWindow(Widget view) async {
  runApp(MaterialApp(
    title: kPemmaProductName,
    debugShowCheckedModeBanner: false,
    theme: pemmaTheme(),
    home: view,
  ));
  final options = WindowOptions(
    size: kPemmaViewerMessageSize,
    center: true,
    title: kPemmaProductName,
    titleBarStyle: TitleBarStyle.normal,
  );
  windowManager.waitUntilReadyToShow(options, () async {
    await windowManager.show();
    await windowManager.focus();
    await windowManager.setResizable(false);
  });
}

/// When the last window the viewer made is closed, the viewer is over: its sessions end and the
/// process exits (the main window is hidden, so nothing else would).
var _watching = false;

void _watchWindows(String firstId) {
  if (_watching) return;
  _watching = true;
  var seen = false;
  Timer.periodic(const Duration(seconds: 1), (_) async {
    final ids = await DesktopMultiWindow.getAllSubWindowIds();
    if (ids.isNotEmpty) {
      seen = true;
    } else if (seen) {
      bind.pemmaViewerStop(id: firstId);
      exit(0);
    }
  });
}

/// Wraps a viewer window's content. Once a second it asks whether the session is over; if so, the
/// window says why, with a Close button. It also gives the window its title once the salon PC has
/// said its name: "Pemma Support — <name>".
class PemmaViewerGuard extends StatefulWidget {
  const PemmaViewerGuard({Key? key, required this.id, required this.child}) : super(key: key);
  final String? id;
  final Widget child;

  @override
  State<PemmaViewerGuard> createState() => _PemmaViewerGuardState();
}

class _PemmaViewerGuardState extends State<PemmaViewerGuard> {
  Timer? _timer;
  String _sentence = '';
  String _hostName = '';

  @override
  void initState() {
    super.initState();
    if (!kPemmaViewerMode) return;
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  void _tick() {
    final id = widget.id;
    if (id == null || !mounted) return;
    final sentence = bind.pemmaViewerEndReason(id: id);
    if (sentence != _sentence) setState(() => _sentence = sentence);
    if (Get.isRegistered<FFI>(tag: id)) {
      final name = Get.find<FFI>(tag: id).ffiModel.pi.hostname;
      if (name.isNotEmpty && name != _hostName) {
        _hostName = name;
        kPemmaViewerTitle = pemmaViewerWindowTitle(name);
        if (kWindowId != null) {
          WindowController.fromWindowId(kWindowId!).setTitle(kPemmaViewerTitle);
        }
      }
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!kPemmaViewerMode || _sentence.isEmpty) return widget.child;
    return Stack(children: [
      widget.child,
      Positioned.fill(
        child: PemmaViewerEndedView(
          sentence: _sentence,
          onClose: () {
            final id = widget.id;
            if (id != null) bind.pemmaViewerStop(id: id);
            exit(0);
          },
        ),
      ),
    ]);
  }
}
