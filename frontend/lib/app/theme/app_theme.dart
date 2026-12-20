import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';

abstract final class AppTheme {
  static ThemeData get dark {
    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      scaffoldBackgroundColor: AppTokens.darkBg,
      colorScheme: const ColorScheme.dark(
        primary: AppTokens.electricBlue,
        onPrimary: Colors.white,
        secondary: AppTokens.cyberCyan,
        onSecondary: Color(0xFF04131E),
        tertiary: AppTokens.crowdIndigo,
        surface: AppTokens.darkCard,
        onSurface: AppTokens.darkTextPrimary,
        surfaceContainerHighest: AppTokens.darkCardElevated,
        outline: AppTokens.darkBorder,
        outlineVariant: Color(0xFF16223D),
        error: AppTokens.riskCritical,
      ),
    );

    final textTheme = _buildTextTheme(base.textTheme, AppTokens.darkTextPrimary, AppTokens.darkTextSecondary);

    return base.copyWith(
      textTheme: textTheme,
      appBarTheme: AppBarTheme(
        backgroundColor: AppTokens.darkBg.withValues(alpha: 0.92),
        foregroundColor: AppTokens.darkTextPrimary,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700),
      ),
      cardTheme: CardThemeData(
        color: AppTokens.darkCard,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(AppTokens.rLg),
          side: const BorderSide(color: AppTokens.darkBorder, width: 1),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: AppTokens.darkSurface,
        hintStyle: const TextStyle(color: AppTokens.darkTextMuted),
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.darkBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.darkBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.cyberCyan, width: 1.5),
        ),
        errorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.riskCritical),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: AppTokens.electricBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
          textStyle: const TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(AppTokens.rMd),
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: AppTokens.darkTextPrimary,
          side: const BorderSide(color: AppTokens.darkBorder),
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(AppTokens.rMd),
          ),
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: AppTokens.darkSurface,
        indicatorColor: AppTokens.electricBlue.withValues(alpha: 0.18),
        surfaceTintColor: Colors.transparent,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontSize: 11.5,
            fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            color: selected ? AppTokens.cyberCyan : AppTokens.darkTextSecondary,
          );
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? AppTokens.cyberCyan : AppTokens.darkTextSecondary,
          );
        }),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: AppTokens.darkSurface,
        indicatorColor: AppTokens.electricBlue.withValues(alpha: 0.2),
        selectedIconTheme: const IconThemeData(color: AppTokens.cyberCyan),
        unselectedIconTheme: const IconThemeData(color: AppTokens.darkTextSecondary),
        selectedLabelTextStyle: const TextStyle(
          color: AppTokens.cyberCyan,
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
        unselectedLabelTextStyle: const TextStyle(
          color: AppTokens.darkTextSecondary,
          fontWeight: FontWeight.w500,
          fontSize: 13,
        ),
      ),
      dividerTheme: const DividerThemeData(color: AppTokens.darkBorder, thickness: 1),
      chipTheme: ChipThemeData(
        backgroundColor: AppTokens.darkCardElevated,
        side: const BorderSide(color: AppTokens.darkBorder),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        labelStyle: const TextStyle(fontSize: 12, color: AppTokens.darkTextPrimary),
      ),
    );
  }

  static ThemeData get light {
    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      scaffoldBackgroundColor: AppTokens.lightBg,
      colorScheme: const ColorScheme.light(
        primary: AppTokens.royalBlue,
        onPrimary: Colors.white,
        secondary: AppTokens.deepCyan,
        onSecondary: Colors.white,
        tertiary: AppTokens.crowdIndigo,
        surface: AppTokens.lightCard,
        onSurface: AppTokens.lightTextPrimary,
        surfaceContainerHighest: AppTokens.lightCardElevated,
        outline: AppTokens.lightBorder,
        outlineVariant: Color(0xFFE7ECF5),
        error: AppTokens.riskCritical,
      ),
    );

    final textTheme = _buildTextTheme(base.textTheme, AppTokens.lightTextPrimary, AppTokens.lightTextSecondary);

    return base.copyWith(
      textTheme: textTheme,
      appBarTheme: AppBarTheme(
        backgroundColor: AppTokens.lightBg.withValues(alpha: 0.94),
        foregroundColor: AppTokens.lightTextPrimary,
        elevation: 0,
        scrolledUnderElevation: 0,
        titleTextStyle: textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700),
      ),
      cardTheme: CardThemeData(
        color: AppTokens.lightCard,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(AppTokens.rLg),
          side: const BorderSide(color: AppTokens.lightBorder, width: 1),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: AppTokens.lightSurface,
        hintStyle: const TextStyle(color: AppTokens.lightTextMuted),
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.lightBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.lightBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(AppTokens.rMd),
          borderSide: const BorderSide(color: AppTokens.royalBlue, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: AppTokens.royalBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
          textStyle: const TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(AppTokens.rMd),
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: AppTokens.lightTextPrimary,
          side: const BorderSide(color: AppTokens.lightBorder),
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(AppTokens.rMd),
          ),
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: AppTokens.lightSurface,
        indicatorColor: AppTokens.royalBlue.withValues(alpha: 0.12),
        surfaceTintColor: Colors.transparent,
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: AppTokens.lightSurface,
        indicatorColor: AppTokens.royalBlue.withValues(alpha: 0.12),
        selectedIconTheme: const IconThemeData(color: AppTokens.royalBlue),
        unselectedIconTheme: const IconThemeData(color: AppTokens.lightTextSecondary),
        selectedLabelTextStyle: const TextStyle(
          color: AppTokens.royalBlue,
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
      ),
      dividerTheme: const DividerThemeData(color: AppTokens.lightBorder, thickness: 1),
    );
  }

  static TextTheme _buildTextTheme(TextTheme base, Color primary, Color secondary) {
    final inter = GoogleFonts.interTextTheme(base);
    final display = GoogleFonts.spaceGroteskTextTheme(base);
    return inter.copyWith(
      displayLarge: display.displayLarge?.copyWith(color: primary, fontWeight: FontWeight.w700, letterSpacing: -1.0),
      displayMedium: display.displayMedium?.copyWith(color: primary, fontWeight: FontWeight.w700, letterSpacing: -0.7),
      headlineLarge: display.headlineLarge?.copyWith(color: primary, fontWeight: FontWeight.w700, letterSpacing: -0.5),
      headlineMedium: display.headlineMedium?.copyWith(color: primary, fontWeight: FontWeight.w700, letterSpacing: -0.3),
      headlineSmall: display.headlineSmall?.copyWith(color: primary, fontWeight: FontWeight.w600),
      titleLarge: display.titleLarge?.copyWith(color: primary, fontWeight: FontWeight.w600),
      titleMedium: inter.titleMedium?.copyWith(color: primary, fontWeight: FontWeight.w600),
      bodyLarge: inter.bodyLarge?.copyWith(color: primary, height: 1.5),
      bodyMedium: inter.bodyMedium?.copyWith(color: secondary, height: 1.45),
      bodySmall: inter.bodySmall?.copyWith(color: secondary, height: 1.4),
      labelLarge: inter.labelLarge?.copyWith(color: primary, fontWeight: FontWeight.w600),
    );
  }
}
