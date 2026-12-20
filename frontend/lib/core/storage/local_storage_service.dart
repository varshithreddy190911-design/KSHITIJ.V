import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:kshitij_v/shared/models/models.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Privacy-minimal local persistence.
///
/// - Sensitive session values use [FlutterSecureStorage].
/// - Scan history stores minimal metadata ONLY (zero raw messages, zero screenshots).
class LocalStorageService {
  LocalStorageService({
    FlutterSecureStorage? secureStorage,
  }) : _secure = secureStorage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _secure;

  static const _kHistory = 'kshitijv_scan_history_v1';
  static const _kThemeDark = 'kshitijv_theme_dark';
  static const _kOnboardingDone = 'kshitijv_onboarding_done';
  static const _kOfflinePreferred = 'kshitijv_offline_preferred';
  static const _kSaveHistoryDefault = 'kshitijv_save_history_default';
  static const _kCrowdShieldOptIn = 'kshitijv_crowdshield_opt_in';
  static const _kDisplayName = 'kshitijv_display_name';
  static const _kLanguage = 'kshitijv_language';
  static const _kSecureSessionHint = 'kshitijv_last_auth_uid';

  Future<bool> isDarkTheme() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_kThemeDark) ?? true;
  }

  Future<void> setDarkTheme(bool dark) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_kThemeDark, dark);
  }

  Future<bool> isOnboardingDone() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_kOnboardingDone) ?? false;
  }

  Future<void> setOnboardingDone(bool done) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_kOnboardingDone, done);
  }

  Future<bool> getOfflinePreferred() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_kOfflinePreferred) ?? false;
  }

  Future<void> setOfflinePreferred(bool value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_kOfflinePreferred, value);
  }

  Future<bool> getSaveHistoryDefault() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_kSaveHistoryDefault) ?? false;
  }

  Future<void> setSaveHistoryDefault(bool value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_kSaveHistoryDefault, value);
  }

  Future<bool> getCrowdShieldOptIn() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_kCrowdShieldOptIn) ?? false;
  }

  Future<void> setCrowdShieldOptIn(bool value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_kCrowdShieldOptIn, value);
  }

  Future<String> getDisplayName() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_kDisplayName) ?? '';
  }

  Future<void> setDisplayName(String value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_kDisplayName, value.trim());
  }

  Future<String> getLanguage() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_kLanguage) ?? 'en';
  }

  Future<void> setLanguage(String value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_kLanguage, value);
  }

  Future<void> saveSessionHint(String? uid) async {
    try {
      if (uid == null) {
        await _secure.delete(key: _kSecureSessionHint);
      } else {
        await _secure.write(key: _kSecureSessionHint, value: uid);
      }
    } catch (_) {
      // Ignore secure storage failures on unsupported desktop environments.
    }
  }

  Future<List<ScanHistoryItem>> loadHistory() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_kHistory);
    if (raw == null || raw.isEmpty) return [];
    try {
      final decoded = jsonDecode(raw) as List<dynamic>;
      return decoded
          .whereType<Map<String, dynamic>>()
          .map(ScanHistoryItem.fromJson)
          .toList();
    } catch (_) {
      return [];
    }
  }

  Future<void> saveHistory(List<ScanHistoryItem> entries) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(
      _kHistory,
      jsonEncode(entries.take(100).map((e) => e.toJson()).toList()),
    );
  }
}
