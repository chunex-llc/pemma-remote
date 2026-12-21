// Pemma Support: the salon-facing views, with no dependency on the Rust bridge, so they can be
// rendered on their own (see test/pemma_screens_test.dart). `pemma.dart` supplies their data.

import 'package:flutter/material.dart';

import 'pemma_logic.dart';

ThemeData pemmaTheme() => ThemeData(
      useMaterial3: true,
      colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFFF05030)),
    );

/// The small window: what this is, the version, and About.
class PemmaHomeView extends StatelessWidget {
  const PemmaHomeView({Key? key, required this.version, required this.onAbout})
      : super(key: key);
  final String version;
  final VoidCallback onAbout;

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
            Text('Version $version', style: Theme.of(context).textTheme.bodySmall),
            const SizedBox(height: 8),
            TextButton(onPressed: onAbout, child: const Text('About')),
          ],
        ),
      ),
    );
  }
}

final ButtonStyle _linkStyle = TextButton.styleFrom(
    padding: EdgeInsets.zero,
    minimumSize: const Size(0, 32),
    alignment: Alignment.centerLeft);

/// The About screen.
class PemmaAboutView extends StatelessWidget {
  const PemmaAboutView({
    Key? key,
    required this.version,
    required this.onOpenSource,
    required this.onOpenLicence,
  }) : super(key: key);
  final String version;
  final VoidCallback onOpenSource;
  final VoidCallback onOpenLicence;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('About')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(kPemmaAboutTitle, style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 8),
            Text('Version $version'),
            const SizedBox(height: 16),
            const Text(kPemmaAboutBasedOn),
            const SizedBox(height: 16),
            TextButton(
                onPressed: onOpenSource,
                style: _linkStyle,
                child: const Text('Source code: github.com/chunex-llc/pemma-remote')),
            const SizedBox(height: 4),
            TextButton(
                onPressed: onOpenLicence,
                style: _linkStyle,
                child: const Text('Licence text (GNU AGPL v3.0)')),
          ],
        ),
      ),
    );
  }
}

/// The banner: one sentence, the elapsed time, Disconnect.
class PemmaBannerView extends StatelessWidget {
  const PemmaBannerView({Key? key, required this.elapsed, required this.onDisconnect})
      : super(key: key);
  final Duration elapsed;
  final VoidCallback onDisconnect;

  @override
  Widget build(BuildContext context) {
    return Material(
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
                  Text(formatElapsed(elapsed),
                      style: const TextStyle(color: Colors.white70, fontSize: 12)),
                ],
              ),
            ),
            TextButton(
              onPressed: onDisconnect,
              style: TextButton.styleFrom(
                  backgroundColor: const Color(0xFFDC2626),
                  foregroundColor: Colors.white),
              child: const Text('Disconnect'),
            ),
          ],
        ),
      ),
    );
  }
}
