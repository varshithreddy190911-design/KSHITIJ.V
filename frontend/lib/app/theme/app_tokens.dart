import 'package:flutter/material.dart';

/// KSHITIJ.V design tokens — Deep Midnight Navy, Controlled Cyan, and Semantic Risk Scale.
abstract final class AppTokens {
  // Dark Palette (Midnight Security Operations Center)
  static const Color darkBg = Color(0xFF060B16);
  static const Color darkSurface = Color(0xFF0D1526);
  static const Color darkCard = Color(0xFF121C33);
  static const Color darkCardElevated = Color(0xFF172440);
  static const Color darkBorder = Color(0xFF1F3054);
  static const Color darkTextPrimary = Color(0xFFF1F5F9);
  static const Color darkTextSecondary = Color(0xFF94A3B8);
  static const Color darkTextMuted = Color(0xFF64748B);

  // Light Palette (Clean Fintech Security)
  static const Color lightBg = Color(0xFFF4F7FC);
  static const Color lightSurface = Color(0xFFFFFFFF);
  static const Color lightCard = Color(0xFFFFFFFF);
  static const Color lightCardElevated = Color(0xFFEDF2FA);
  static const Color lightBorder = Color(0xFFDCE3F0);
  static const Color lightTextPrimary = Color(0xFF0B1221);
  static const Color lightTextSecondary = Color(0xFF475569);
  static const Color lightTextMuted = Color(0xFF64748B);

  // Brand Accents
  static const Color electricBlue = Color(0xFF3B82F6);
  static const Color royalBlue = Color(0xFF2563EB);
  static const Color cyberCyan = Color(0xFF22D3EE);
  static const Color deepCyan = Color(0xFF0891B2);
  static const Color crowdIndigo = Color(0xFF6366F1);

  // Semantic Risk Colors (Restrained, high-contrast)
  static const Color riskLow = Color(0xFF10B981);
  static const Color riskMedium = Color(0xFFF59E0B);
  static const Color riskHigh = Color(0xFFF97316);
  static const Color riskCritical = Color(0xFFEF4444);
  static const Color riskUnknown = Color(0xFF94A3B8);

  // Spacing Scale
  static const double s4 = 4;
  static const double s8 = 8;
  static const double s12 = 12;
  static const double s16 = 16;
  static const double s20 = 20;
  static const double s24 = 24;
  static const double s32 = 32;

  // Radii
  static const double rSm = 10;
  static const double rMd = 14;
  static const double rLg = 18;
  static const double rXl = 24;

  static Color riskColor(String level) {
    switch (level.toUpperCase()) {
      case 'CRITICAL':
        return riskCritical;
      case 'HIGH':
        return riskHigh;
      case 'MEDIUM':
        return riskMedium;
      case 'LOW':
        return riskLow;
      default:
        return riskUnknown;
    }
  }

  static String riskDisplayLabel(String level) {
    switch (level.toUpperCase()) {
      case 'CRITICAL':
        return 'Critical Risk';
      case 'HIGH':
        return 'High Risk';
      case 'MEDIUM':
        return 'Medium Risk';
      case 'LOW':
        return 'Low Risk';
      default:
        return 'Unknown / Insufficient Evidence';
    }
  }

  static IconData riskIcon(String level) {
    switch (level.toUpperCase()) {
      case 'CRITICAL':
        return Icons.gpp_bad_rounded;
      case 'HIGH':
        return Icons.warning_amber_rounded;
      case 'MEDIUM':
        return Icons.shield_outlined;
      case 'LOW':
        return Icons.verified_user_outlined;
      default:
        return Icons.help_outline_rounded;
    }
  }
}
