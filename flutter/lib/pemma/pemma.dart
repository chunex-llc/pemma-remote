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

const Size kPemmaHomeWindowSize = Size(440, 360);
const Size kPemmaBannerWindowSize = Size(420, 64);

ThemeData _pemmaTheme() => ThemeData(
      useMaterial3: true,
      colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFFF05030)),
    );

/// The program opened from the Start menu or the tray: a small window, nothing to operate.
Future<void> runPemmaHome({bool showAbout = false}) async {
  runApp(MaterialApp(
    title: kPemmaProductName,
    debugShowCheckedModeBanner: false,
    theme: _pemmaTheme(),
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
  @override
  void initState() {
    super.initState();
    if (widget.showAboutFirst) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _openAbout());
    }
  }

  void _openAbout() {
    Navigator.of(context)
        .push(MaterialPageRoute(builder: (_) => const PemmaAboutPage()));
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Padding(
        padding: const EdgeInsets.all(28),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Image.asset('assets/icon.png', width: 72, height: 72),
            const SizedBox(height: 16),
            Text(kPemmaProductName,
                style: Theme.of(context).textTheme.headlineSmall),
            const SizedBox(height: 12),
            const Text(kPemmaHomeSentence, textAlign: TextAlign.center),
            const SizedBox(height: 16),
            FutureBuilder<String>(
              future: _version(),
              builder: (context, snapshot) => Text(
                'Version ${snapshot.data ?? ''}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
            const SizedBox(height: 8),
            TextButton(onPressed: _openAbout, child: const Text('About')),
          ],
        ),
      ),
    );
  }
}

class PemmaAboutPage extends StatelessWidget {
  const PemmaAboutPage({Key? key}) : super(key: key);

  Widget _link(String text, String url) => TextButton(
        onPressed: () => launchUrl(Uri.parse(url)),
        child: Text(text),
      );

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('About')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(kPemmaAboutTitle,
                style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 8),
            FutureBuilder<String>(
              future: _version(),
              builder: (context, snapshot) => Text('Version ${snapshot.data ?? ''}'),
            ),
            const SizedBox(height: 16),
            const Text(kPemmaAboutBasedOn),
            const SizedBox(height: 16),
            _link('Source code: github.com/chunex-llc/pemma-remote', kPemmaSourceUrl),
            _link('Licence text (GNU AGPL v3.0)', kPemmaLicenceUrl),
          ],
        ),
      ),
    );
  }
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
        builder: (context, model, _) => Material(
          color: const Color(0xFF1F2937),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: Row(
              children: [
                const Icon(Icons.screen_share, color: Colors.white),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(kPemmaBannerSentence,
                          style: TextStyle(
                              color: Colors.white,
                              fontWeight: FontWeight.w600,
                              fontSize: 15)),
                      Text(formatElapsed(_elapsed),
                          style: const TextStyle(color: Colors.white70, fontSize: 12)),
                    ],
                  ),
                ),
                TextButton(
                  onPressed: () => gFFI.serverModel.closeAll(),
                  style: TextButton.styleFrom(
                      backgroundColor: const Color(0xFFDC2626),
                      foregroundColor: Colors.white),
                  child: const Text('Disconnect'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
