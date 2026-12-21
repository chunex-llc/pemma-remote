// Pemma Support: what a salon sees. A small window that says what this is, an About screen, and
// the banner shown while a session is open. Nothing here can change what a session may do.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:window_manager/window_manager.dart';

import '../common.dart';
import '../models/platform_model.dart';
import '../models/server_model.dart';
import 'pemma_logic.dart';
import 'pemma_views.dart';

const Size kPemmaHomeWindowSize = Size(440, 360);
const Size kPemmaBannerWindowSize = Size(420, 64);

/// The program opened from the Start menu or the tray: a small window, nothing to operate.
Future<void> runPemmaHome({bool showAbout = false}) async {
  runApp(MaterialApp(
    title: kPemmaProductName,
    debugShowCheckedModeBanner: false,
    theme: pemmaTheme(),
    home: PemmaHomePage(showAboutFirst: showAbout),
  ));
  final options = WindowOptions(
    size: kPemmaHomeWindowSize,
    center: true,
    title: kPemmaProductName,
    titleBarStyle: TitleBarStyle.normal,
  );
  windowManager.waitUntilReadyToShow(options, () async {
    await windowManager.show();
    await windowManager.focus();
    await windowManager.setOpacity(1);
    await windowManager.setTitle(kPemmaProductName);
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
  const PemmaHomePage({Key? key, this.showAboutFirst = false}) : super(key: key);
  final bool showAboutFirst;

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
    if (widget.showAboutFirst) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _openAbout());
    }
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
      // Keep it where it was put, above everything else.
      windowManager.setAlwaysOnTop(true);
    });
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
