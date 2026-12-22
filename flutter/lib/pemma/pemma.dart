// Pemma Support: what a salon sees. A small window that says what this is, an About screen, and
// the banner shown while a session is open. Nothing here can change what a session may do.

import 'dart:async';
import 'dart:math' show Rectangle;

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:window_manager/window_manager.dart';
import 'package:window_size/window_size.dart' as window_size;

import '../common.dart';
import '../models/platform_model.dart';
import '../models/server_model.dart';
import 'pemma_logic.dart';
import 'pemma_viewer.dart';
import 'pemma_views.dart';

const Size kPemmaHomeWindowSize = Size(440, 360);
const Size kPemmaBannerWindowSize = Size(420, 64);

/// The program opened from the Start menu or the tray: a small window, nothing to operate.
Future<void> runPemmaHome({bool showAbout = false}) async {
  // About is a window of its own (a second program start with `--about`), so the tray can open it
  // whether or not the small window is open. Its title is what the program's start-up looks for.
  final title = pemmaWindowTitle(showAbout);
  // A Remote link that arrives while this window is open opens the viewer (on a staff Mac); it is
  // not ignored. (A salon's Mac refuses it, and says so.)
  if (isMacOS) listenForPemmaViewerLinks();
  runApp(MaterialApp(
    title: kPemmaProductName,
    debugShowCheckedModeBanner: false,
    theme: pemmaTheme(),
    home: showAbout ? const PemmaAboutPage() : const PemmaHomePage(),
  ));
  final options = WindowOptions(
    size: kPemmaHomeWindowSize,
    center: true,
    title: title,
    titleBarStyle: TitleBarStyle.normal,
  );
  windowManager.waitUntilReadyToShow(options, () async {
    await windowManager.show();
    await windowManager.focus();
    await windowManager.setOpacity(1);
    await windowManager.setTitle(title);
    await windowManager.setResizable(false);
  });
}

Future<String> _version() async {
  try {
    return await bind.mainGetVersion();
  } catch (_) {
    return '';
  }
}

class PemmaHomePage extends StatefulWidget {
  const PemmaHomePage({Key? key}) : super(key: key);

  @override
  State<PemmaHomePage> createState() => _PemmaHomePageState();
}

class _PemmaHomePageState extends State<PemmaHomePage> {
  String _versionText = '';

  @override
  void initState() {
    super.initState();
    _version().then((v) {
      if (mounted) setState(() => _versionText = v);
    });
  }

  void _openAbout() {
    Navigator.of(context)
        .push(MaterialPageRoute(builder: (_) => const PemmaAboutPage()));
  }

  @override
  Widget build(BuildContext context) =>
      PemmaHomeView(version: _versionText, onAbout: _openAbout);
}

class PemmaAboutPage extends StatefulWidget {
  const PemmaAboutPage({Key? key}) : super(key: key);

  @override
  State<PemmaAboutPage> createState() => _PemmaAboutPageState();
}

class _PemmaAboutPageState extends State<PemmaAboutPage> {
  String _versionText = '';

  @override
  void initState() {
    super.initState();
    _version().then((v) {
      if (mounted) setState(() => _versionText = v);
    });
  }

  @override
  Widget build(BuildContext context) => PemmaAboutView(
        version: _versionText,
        onOpenSource: () => launchUrl(Uri.parse(kPemmaSourceUrl)),
        onOpenLicence: () => launchUrl(Uri.parse(kPemmaLicenceUrl)),
      );
}

/// The banner shown while a session is open: one sentence, the time, and Disconnect. It cannot be
/// closed, minimised or hidden without ending the session.
class PemmaBannerPage extends StatefulWidget {
  const PemmaBannerPage({Key? key}) : super(key: key);

  @override
  State<PemmaBannerPage> createState() => _PemmaBannerPageState();
}

class _PemmaBannerPageState extends State<PemmaBannerPage> with WindowListener {
  final BannerState _state = BannerState();
  Timer? _tick;
  Duration _elapsed = Duration.zero;

  @override
  void initState() {
    super.initState();
    windowManager.addListener(this);
    _hold();
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;
      final open = gFFI.serverModel.clients.length;
      setState(() => _elapsed = _state.update(open, DateTime.now()) ?? Duration.zero);
      _keepShown();
    });
  }

  bool _keeping = false;

  /// Every second: if the banner was hidden, minimised, dragged off every screen or pushed under
  /// other windows, it is shown again, brought back on screen and put above everything else.
  /// (The window's own close, minimise and, on macOS, Quit and Hide are already refused; this is
  /// for what still gets through, such as another program hiding the window.)
  Future<void> _keepShown() async {
    if (_keeping) return;
    _keeping = true;
    try {
      // Tell the banner process the window is running: it vouches for the window to the host, and
      // the host ends the session if the banner goes quiet.
      bind.pemmaBannerBeat();
      if (!await windowManager.isVisible()) await windowManager.show();
      if (await windowManager.isMinimized()) await windowManager.restore();
      final bounds = await windowManager.getBounds();
      final screens = (await window_size.getScreenList())
          .map((s) => Rectangle<double>(s.visibleFrame.left, s.visibleFrame.top,
              s.visibleFrame.width, s.visibleFrame.height))
          .toList();
      if (screens.isNotEmpty &&
          !bannerIsOnScreen(
              Rectangle<double>(bounds.left, bounds.top, bounds.width, bounds.height),
              screens)) {
        await windowManager.setAlignment(Alignment.topCenter);
      }
      await windowManager.setAlwaysOnTop(true);
    } catch (_) {
      // Try again at the next tick.
    } finally {
      _keeping = false;
    }
  }

  Future<void> _hold() async {
    try {
      await windowManager.setPreventClose(true);
      await windowManager.setMinimizable(false);
    } catch (_) {}
  }

  @override
  void dispose() {
    _tick?.cancel();
    windowManager.removeListener(this);
    super.dispose();
  }

  // Closing and minimising do nothing: only Disconnect (or the session ending) removes it.
  @override
  void onWindowClose() {}

  @override
  void onWindowMinimize() {
    windowManager.restore();
  }

  @override
  Widget build(BuildContext context) {
    return ChangeNotifierProvider.value(
      value: gFFI.serverModel,
      child: Consumer<ServerModel>(
        builder: (context, model, _) => PemmaBannerView(
          elapsed: _elapsed,
          onDisconnect: () => gFFI.serverModel.closeAll(),
        ),
      ),
    );
  }
}
