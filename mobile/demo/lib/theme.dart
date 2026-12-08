// The burrow-and-lantern look: dark loam, a lantern's amber glow, the
// faint contour lines of tunnels underground.
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';

class Burrow {
  static const loam = Color(0xFF14100C); // background
  static const soil = Color(0xFF1F1913); // surfaces
  static const root = Color(0xFF3A2E22); // lines, borders
  static const lantern = Color(0xFFF2A93B); // the accent: light
  static const ember = Color(0xFFE0612F); // second accent: names, warnings
  static const parchment = Color(0xFFEFE6D8); // text
  static const dust = Color(0xFFA89782); // muted text

  static TextStyle display(double size, {Color color = parchment, FontWeight weight = FontWeight.w600}) =>
      GoogleFonts.fraunces(fontSize: size, color: color, fontWeight: weight, height: 1.05, letterSpacing: -0.5);

  static TextStyle body(double size, {Color color = parchment, FontWeight weight = FontWeight.w400}) =>
      GoogleFonts.karla(fontSize: size, color: color, fontWeight: weight, height: 1.35);

  static TextStyle mono(double size, {Color color = dust}) =>
      GoogleFonts.jetBrainsMono(fontSize: size, color: color, letterSpacing: 0.2);

  static ThemeData theme() {
    final base = ThemeData(useMaterial3: true, brightness: Brightness.dark);
    return base.copyWith(
      scaffoldBackgroundColor: loam,
      colorScheme: const ColorScheme.dark(
        primary: lantern,
        onPrimary: loam,
        secondary: ember,
        surface: soil,
        onSurface: parchment,
        outline: root,
      ),
      textTheme: GoogleFonts.karlaTextTheme(base.textTheme).apply(bodyColor: parchment, displayColor: parchment),
      appBarTheme: AppBarTheme(
        backgroundColor: Colors.transparent,
        elevation: 0,
        scrolledUnderElevation: 0,
        titleTextStyle: display(22),
        iconTheme: const IconThemeData(color: parchment),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: soil,
        hintStyle: body(15, color: dust),
        labelStyle: body(14, color: dust),
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: root)),
        enabledBorder:
            OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: root)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: lantern, width: 1.4)),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: lantern,
          foregroundColor: loam,
          textStyle: body(16, weight: FontWeight.w700),
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 16),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: parchment,
          side: const BorderSide(color: root),
          textStyle: body(16, weight: FontWeight.w600),
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 16),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: soil,
        contentTextStyle: body(14),
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12), side: const BorderSide(color: root)),
      ),
      bottomSheetTheme: const BottomSheetThemeData(backgroundColor: soil, showDragHandle: true),
      dialogTheme: DialogThemeData(backgroundColor: soil, titleTextStyle: display(22)),
    );
  }
}

/// The background: a lantern's glow over tunnel contours.
class BurrowBackground extends StatelessWidget {
  const BurrowBackground({super.key, required this.child, this.glow = const Alignment(-0.8, -0.9)});
  final Widget child;
  final Alignment glow;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        gradient: RadialGradient(
          center: glow,
          radius: 1.25,
          colors: [Burrow.lantern.withValues(alpha: 0.16), Burrow.ember.withValues(alpha: 0.05), Burrow.loam],
          stops: const [0, 0.35, 1],
        ),
      ),
      child: CustomPaint(painter: _Contours(), child: child),
    );
  }
}

class _Contours extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = Burrow.root.withValues(alpha: 0.35);
    // Tunnels: a few wandering contour bands across the lower half.
    for (var band = 0; band < 7; band++) {
      final path = Path();
      final y0 = size.height * (0.42 + band * 0.085);
      for (var x = 0.0; x <= size.width; x += 6) {
        final t = x / size.width;
        final y = y0 + math.sin(t * math.pi * (1.3 + band * 0.17) + band) * (10 + band * 2.5);
        x == 0 ? path.moveTo(x, y) : path.lineTo(x, y);
      }
      canvas.drawPath(path, paint);
    }
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

/// Fades and lifts its child in, after delay: for staggered reveals.
class Reveal extends StatelessWidget {
  const Reveal({super.key, required this.child, this.delay = Duration.zero});
  final Widget child;
  final Duration delay;

  @override
  Widget build(BuildContext context) {
    final total = delay + const Duration(milliseconds: 420);
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1),
      duration: total,
      curve: Interval(delay.inMilliseconds / total.inMilliseconds, 1, curve: Curves.easeOutCubic),
      builder: (context, v, child) => Opacity(
        opacity: v,
        child: Transform.translate(offset: Offset(0, (1 - v) * 14), child: child),
      ),
      child: child,
    );
  }
}

/// A member key or ID, shortened for display.
String short(String hex) => hex.length > 8 ? hex.substring(0, 8) : hex;
