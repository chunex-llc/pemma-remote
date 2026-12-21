// Renders the salon-facing views to PNG files (docs/screens). Run with
//   flutter test test/pemma_screens_test.dart --update-goldens
// The views are drawn at the sizes of their windows, with the Material fonts, but without the
// operating system's window frame.

import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/pemma/pemma_views.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> _loadFonts() async {
  final flutterRoot = Platform.environment['FLUTTER_ROOT'] ??
      File(Platform.resolvedExecutable).parent.parent.parent.parent.path;
  Future<void> load(String family, String file) async {
    final f = File('$flutterRoot/bin/cache/artifacts/material_fonts/$file');
    if (!f.existsSync()) return;
    final loader = FontLoader(family)
      ..addFont(Future.value(ByteData.view(f.readAsBytesSync().buffer)));
    await loader.load();
  }

  await load('Roboto', 'Roboto-Regular.ttf');
  await load('Roboto', 'Roboto-Medium.ttf');
  await load('MaterialIcons', 'MaterialIcons-Regular.otf');
}

Widget _framed(Widget child, Size size) => MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: pemmaTheme().copyWith(
          textTheme: pemmaTheme().textTheme.apply(fontFamily: 'Roboto')),
      home: MediaQuery(
        data: MediaQueryData(size: size),
        child: SizedBox(width: size.width, height: size.height, child: child),
      ),
    );

Future<void> _shot(WidgetTester tester, Widget view, Size size, String name) async {
  await tester.binding.setSurfaceSize(size);
  tester.view.devicePixelRatio = 2.0;
  await tester.pumpWidget(RepaintBoundary(child: _framed(view, size)));
  // The icon is an asset: decode it before the picture is taken.
  await tester.runAsync(() async {
    await precacheImage(const AssetImage('assets/icon.png'),
        tester.element(find.byType(Scaffold).evaluate().isEmpty
            ? find.byType(Material).first
            : find.byType(Scaffold).first));
  });
  await tester.pumpAndSettle();
  await expectLater(find.byType(RepaintBoundary).first, matchesGoldenFile('../../docs/screens/$name'));
}

void main() {
  setUpAll(_loadFonts);

  testWidgets('the small window', (tester) async {
    await _shot(tester, PemmaHomeView(version: '0.1.0', onAbout: () {}),
        const Size(440, 360), 'small-window.png');
  });

  testWidgets('About', (tester) async {
    await _shot(
        tester,
        PemmaAboutView(version: '0.1.0', onOpenSource: () {}, onOpenLicence: () {}),
        const Size(440, 360),
        'about.png');
  });

  testWidgets('the banner', (tester) async {
    await _shot(
        tester,
        PemmaBannerView(elapsed: const Duration(minutes: 3, seconds: 21), onDisconnect: () {}),
        const Size(420, 64),
        'banner.png');
  });
}
