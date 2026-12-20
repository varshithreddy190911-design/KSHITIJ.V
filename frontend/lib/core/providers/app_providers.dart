import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/core/network/api_client.dart';
import 'package:kshitij_v/core/storage/local_storage_service.dart';
import 'package:kshitij_v/shared/models/models.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

final apiClientProvider = Provider<KshitijApiClient>((ref) => KshitijApiClient());

final localStorageProvider =
    Provider<LocalStorageService>((ref) => LocalStorageService());

/// Theme mode state (Dark midnight navy default, supports Light theme).
class ThemeModeNotifier extends StateNotifier<ThemeMode> {
  ThemeModeNotifier(this._storage) : super(ThemeMode.dark) {
    _load();
  }

  final LocalStorageService _storage;

  Future<void> _load() async {
    final dark = await _storage.isDarkTheme();
    state = dark ? ThemeMode.dark : ThemeMode.light;
  }

  Future<void> toggle() async {
    final nextDark = state != ThemeMode.dark;
    state = nextDark ? ThemeMode.dark : ThemeMode.light;
    await _storage.setDarkTheme(nextDark);
  }
}

final themeModeProvider = StateNotifierProvider<ThemeModeNotifier, ThemeMode>(
  (ref) => ThemeModeNotifier(ref.watch(localStorageProvider)),
);

/// Global backend health check.
final healthStatusProvider = FutureProvider<HealthStatus>((ref) async {
  return ref.watch(apiClientProvider).checkHealth();
});

/// Currently viewed ScanResult passed to `/results`.
final latestScanResultProvider = StateProvider<ScanResult?>((ref) => null);

/// User-selected offline & privacy preferences.
class PrivacyPrefsState {
  const PrivacyPrefsState({
    this.saveHistoryDefault = false,
    this.crowdShieldOptIn = false,
    this.offlineModePreferred = false,
    this.displayName = '',
    this.language = 'en',
  });

  final bool saveHistoryDefault;
  final bool crowdShieldOptIn;
  final bool offlineModePreferred;
  final String displayName;
  final String language;

  PrivacyPrefsState copyWith({
    bool? saveHistoryDefault,
    bool? crowdShieldOptIn,
    bool? offlineModePreferred,
    String? displayName,
    String? language,
  }) =>
      PrivacyPrefsState(
        saveHistoryDefault: saveHistoryDefault ?? this.saveHistoryDefault,
        crowdShieldOptIn: crowdShieldOptIn ?? this.crowdShieldOptIn,
        offlineModePreferred: offlineModePreferred ?? this.offlineModePreferred,
        displayName: displayName ?? this.displayName,
        language: language ?? this.language,
      );
}

class PrivacyPrefsNotifier extends StateNotifier<PrivacyPrefsState> {
  PrivacyPrefsNotifier(this._storage) : super(const PrivacyPrefsState()) {
    _load();
  }

  final LocalStorageService _storage;

  Future<void> _load() async {
    state = PrivacyPrefsState(
      saveHistoryDefault: await _storage.getSaveHistoryDefault(),
      crowdShieldOptIn: await _storage.getCrowdShieldOptIn(),
      offlineModePreferred: await _storage.getOfflinePreferred(),
      displayName: await _storage.getDisplayName(),
      language: await _storage.getLanguage(),
    );
  }

  Future<void> setSaveHistoryDefault(bool v) async {
    state = state.copyWith(saveHistoryDefault: v);
    await _storage.setSaveHistoryDefault(v);
  }

  Future<void> setCrowdShieldOptIn(bool v) async {
    state = state.copyWith(crowdShieldOptIn: v);
    await _storage.setCrowdShieldOptIn(v);
  }

  Future<void> setOfflineModePreferred(bool v) async {
    state = state.copyWith(offlineModePreferred: v);
    await _storage.setOfflinePreferred(v);
  }

  Future<void> setDisplayName(String v) async {
    state = state.copyWith(displayName: v.trim());
    await _storage.setDisplayName(v);
  }

  Future<void> setLanguage(String v) async {
    state = state.copyWith(language: v);
    await _storage.setLanguage(v);
  }
}

final privacyPrefsProvider =
    StateNotifierProvider<PrivacyPrefsNotifier, PrivacyPrefsState>(
  (ref) => PrivacyPrefsNotifier(ref.watch(localStorageProvider)),
);

/// Privacy-minimal Scan History (NO raw messages, NO screenshots).
class ScanHistoryNotifier extends StateNotifier<List<ScanHistoryItem>> {
  ScanHistoryNotifier(this._storage) : super(const []) {
    _load();
  }

  final LocalStorageService _storage;

  Future<void> _load() async {
    state = await _storage.loadHistory();
  }

  Future<void> addFromResult(ScanResult result) async {
    final entry = ScanHistoryItem(
      id: DateTime.now().microsecondsSinceEpoch.toString(),
      scanType: result.scanType,
      riskScore: result.riskScore,
      riskLevel: result.riskLevel,
      riskLabel: result.riskLabel,
      summary: result.summary,
      indicators: result.suspiciousIndicators,
      tactics: result.detectedTactics,
      recommendedActions: result.recommendedActions,
      isOffline: result.isOffline,
      createdAt: result.analyzedAt,
    );
    state = [entry, ...state];
    await _storage.saveHistory(state);
  }

  Future<void> removeById(String id) async {
    state = state.where((e) => e.id != id).toList();
    await _storage.saveHistory(state);
  }

  Future<void> clearAll() async {
    state = const [];
    await _storage.saveHistory(state);
  }
}

final scanHistoryProvider =
    StateNotifierProvider<ScanHistoryNotifier, List<ScanHistoryItem>>(
  (ref) => ScanHistoryNotifier(ref.watch(localStorageProvider)),
);

/// Real Supabase Auth state (never fake authentication!).
class AuthStateModel {
  const AuthStateModel({
    this.userId,
    this.email,
    this.accessToken,
    this.isLoading = false,
    this.errorMessage,
    required this.isConfigured,
  });

  final String? userId;
  final String? email;
  final String? accessToken;
  final bool isLoading;
  final String? errorMessage;
  final bool isConfigured;

  bool get isAuthenticated => userId != null && accessToken != null;

  AuthStateModel copyWith({
    String? userId,
    String? email,
    String? accessToken,
    bool? isLoading,
    String? errorMessage,
    bool clearError = false,
  }) =>
      AuthStateModel(
        userId: userId ?? this.userId,
        email: email ?? this.email,
        accessToken: accessToken ?? this.accessToken,
        isLoading: isLoading ?? this.isLoading,
        errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
        isConfigured: isConfigured,
      );
}

class AuthNotifier extends StateNotifier<AuthStateModel> {
  AuthNotifier(this._storage)
      : super(AuthStateModel(isConfigured: AppConfig.hasSupabaseConfig)) {
    _init();
  }

  final LocalStorageService _storage;

  void _init() {
    if (!AppConfig.hasSupabaseConfig) return;
    try {
      final client = Supabase.instance.client;
      final session = client.auth.currentSession;
      if (session != null) {
        state = AuthStateModel(
          userId: session.user.id,
          email: session.user.email,
          accessToken: session.accessToken,
          isConfigured: true,
        );
      }
      client.auth.onAuthStateChange.listen((data) {
        final s = data.session;
        if (s != null) {
          state = AuthStateModel(
            userId: s.user.id,
            email: s.user.email,
            accessToken: s.accessToken,
            isConfigured: true,
          );
          _storage.saveSessionHint(s.user.id);
        } else {
          state = const AuthStateModel(isConfigured: true);
          _storage.saveSessionHint(null);
        }
      });
    } catch (_) {
      state = const AuthStateModel(isConfigured: false);
    }
  }

  Future<bool> signIn(String email, String password) async {
    if (!state.isConfigured) {
      state = state.copyWith(
        errorMessage:
            'Supabase Auth is not configured in this build. Launch Flutter with --dart-define=SUPABASE_URL=... and SUPABASE_PUBLISHABLE_KEY=...',
      );
      return false;
    }
    state = state.copyWith(isLoading: true, clearError: true);
    try {
      final resp = await Supabase.instance.client.auth.signInWithPassword(
        email: email.trim(),
        password: password,
      );
      if (resp.session == null) {
        state = state.copyWith(
          isLoading: false,
          errorMessage: 'Sign-in succeeded but no active session was returned.',
        );
        return false;
      }
      state = AuthStateModel(
        userId: resp.session!.user.id,
        email: resp.session!.user.email,
        accessToken: resp.session!.accessToken,
        isConfigured: true,
      );
      return true;
    } on AuthException catch (e) {
      state = state.copyWith(isLoading: false, errorMessage: e.message);
      return false;
    } catch (_) {
      state = state.copyWith(
        isLoading: false,
        errorMessage: 'Could not reach Supabase Auth. Check your network connection.',
      );
      return false;
    }
  }

  Future<bool> signUp(String email, String password) async {
    if (!state.isConfigured) {
      state = state.copyWith(
        errorMessage:
            'Supabase Auth is not configured in this build. Provide SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY via --dart-define.',
      );
      return false;
    }
    state = state.copyWith(isLoading: true, clearError: true);
    try {
      final resp = await Supabase.instance.client.auth.signUp(
        email: email.trim(),
        password: password,
      );
      state = AuthStateModel(
        userId: resp.session?.user.id,
        email: resp.session?.user.email ?? email.trim(),
        accessToken: resp.session?.accessToken,
        isConfigured: true,
        errorMessage: resp.session == null
            ? 'Verification email sent! Please confirm your email before signing in.'
            : null,
      );
      return true;
    } on AuthException catch (e) {
      state = state.copyWith(isLoading: false, errorMessage: e.message);
      return false;
    } catch (_) {
      state = state.copyWith(
        isLoading: false,
        errorMessage: 'Registration failed. Please check your connection and try again.',
      );
      return false;
    }
  }

  Future<void> signOut() async {
    if (state.isConfigured) {
      try {
        await Supabase.instance.client.auth.signOut();
      } catch (_) {}
    }
    await _storage.saveSessionHint(null);
    state = AuthStateModel(isConfigured: state.isConfigured);
  }
}

final authProvider = StateNotifierProvider<AuthNotifier, AuthStateModel>(
  (ref) => AuthNotifier(ref.watch(localStorageProvider)),
);

/// CrowdShield public stats and corroborated clusters (>= 2 distinct users).
final crowdShieldStatsProvider = FutureProvider<CrowdShieldStats>((ref) async {
  return ref.watch(apiClientProvider).fetchCrowdShieldStats();
});

final crowdShieldClustersProvider =
    FutureProvider<List<CrowdShieldCluster>>((ref) async {
  return ref.watch(apiClientProvider).fetchCrowdShieldClusters();
});
