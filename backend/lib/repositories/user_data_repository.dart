import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';

/// RLS-respecting Supabase PostgREST client for personal user data:
/// `scan_history`, `user_profiles`, and `user_privacy_preferences`.
///
/// Always forwards the **authenticated user's Bearer JWT** with the publishable
/// key — NEVER uses `SUPABASE_SERVICE_ROLE_KEY` — so Postgres RLS strictly
/// enforces tenant isolation.
class SupabaseUserDataRepository {
  SupabaseUserDataRepository(this._settings, {http.Client? httpClient})
      : _client = httpClient;

  final AppSettings _settings;
  final http.Client? _client;

  String _baseUrl() {
    if (!_settings.hasSupabaseAuthConfig) {
      throw const ServiceUnavailableException(
        'Supabase user data service is not configured on this server.',
        errorCode: 'database_not_configured',
      );
    }
    return _settings.supabaseUrl!.trim().replaceAll(RegExp(r'/+$'), '');
  }

  Map<String, String> _userHeaders(String accessToken, {String? prefer}) {
    return {
      'apikey': _settings.supabasePublishableKey!.trim(),
      'Authorization': 'Bearer $accessToken',
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      if (prefer != null) 'Prefer': prefer,
    };
  }

  Future<http.Response> _send(http.Request req) async {
    final client = _client ?? http.Client();
    final owns = _client == null;
    try {
      req.followRedirects = false;
      final streamed = await client.send(req).timeout(
            Duration(seconds: _settings.crowdShieldTimeoutSeconds),
          );
      return await http.Response.fromStream(streamed);
    } on TimeoutException {
      throw const ServiceUnavailableException(
        'Database request timed out.',
        errorCode: 'database_timeout',
      );
    } on SocketException {
      throw const ServiceUnavailableException(
        'Could not reach database service.',
        errorCode: 'database_unavailable',
      );
    } finally {
      if (owns) client.close();
    }
  }

  void _checkError(http.Response resp) {
    if (resp.statusCode == 401 || resp.statusCode == 403) {
      throw const UnauthorizedException(
        'You do not have permission to access this resource.',
        errorCode: 'forbidden_or_expired',
      );
    }
    if (resp.statusCode >= 400) {
      throw const ServiceUnavailableException(
        'Database operation failed safely. Ensure migrations have been applied.',
        errorCode: 'database_error',
      );
    }
  }

  Future<List<Map<String, dynamic>>> listScanHistory({
    required String accessToken,
    required String userId,
    int limit = 50,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/scan_history').replace(
      queryParameters: {
        'select':
            'id,user_id,message_type,language,risk_score,risk_level,risk_label,'
                'summary,detected_indicators,scam_dna_results,evidence,'
                'missing_verification,recommended_actions,limitations,'
                'confidence,prompt_injection_detected,analysis_mode,provider,created_at',
        'user_id': 'eq.$userId',
        'order': 'created_at.desc',
        'limit': limit.clamp(1, 100).toString(),
      },
    );
    final req = http.Request('GET', uri)..headers.addAll(_userHeaders(accessToken));
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    return decoded is List
        ? decoded.whereType<Map<String, dynamic>>().toList()
        : const [];
  }

  Future<Map<String, dynamic>> createScanHistory({
    required String accessToken,
    required String userId,
    required String scanInput,
    required String messageType,
    required String language,
    required int riskScore,
    required String riskLevel,
    required String riskLabel,
    required String summary,
    required List<dynamic> detectedIndicators,
    required List<dynamic> scamDnaResults,
    required List<dynamic> evidence,
    required List<dynamic> missingVerification,
    required List<dynamic> recommendedActions,
    required List<dynamic> limitations,
    required String confidence,
    required bool promptInjectionDetected,
    required String analysisMode,
    required String provider,
  }) async {
    final allowedTypes = const {
      'auto',
      'sms',
      'whatsapp',
      'email',
      'job_offer',
      'payment_request',
      'bank_kyc',
      'other',
    };
    final safeType = allowedTypes.contains(messageType) ? messageType : 'auto';
    // Preserve compatibility with existing scan_history CHECK constraint (LOW|MEDIUM|HIGH|INCONCLUSIVE).
    final safeLevel = riskLevel == 'CRITICAL' ? 'HIGH' : riskLevel;
    final safeConf =
        const {'LOW', 'MEDIUM', 'HIGH'}.contains(confidence) ? confidence : 'LOW';
    final safeMode = analysisMode == 'ai' ? 'ai' : 'mock';
    final safeInput = scanInput.trim().isEmpty
        ? '[Redacted — metadata only]'
        : (scanInput.trim().length > 10000
            ? scanInput.trim().substring(0, 10000)
            : scanInput.trim());

    final uri = Uri.parse('${_baseUrl()}/rest/v1/scan_history');
    final req = http.Request('POST', uri)
      ..headers.addAll(_userHeaders(accessToken, prefer: 'return=representation'))
      ..body = jsonEncode({
        'user_id': userId,
        'scan_input': safeInput,
        'message_type': safeType,
        'language': language.length > 16 ? language.substring(0, 16) : language,
        'risk_score': riskScore.clamp(0, 100),
        'risk_level': safeLevel,
        'risk_label': riskLabel,
        'summary': summary,
        'detected_indicators': detectedIndicators,
        'scam_dna_results': scamDnaResults,
        'evidence': evidence,
        'missing_verification': missingVerification,
        'recommended_actions': recommendedActions,
        'limitations': limitations,
        'confidence': safeConf,
        'prompt_injection_detected': promptInjectionDetected,
        'analysis_mode': safeMode,
        'provider': provider,
      });
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    if (decoded is List && decoded.isNotEmpty) {
      return decoded.first as Map<String, dynamic>;
    }
    throw const ServiceUnavailableException(
      'Scan history record was not returned by database.',
      errorCode: 'database_error',
    );
  }

  Future<Map<String, dynamic>?> getScanHistoryById({
    required String accessToken,
    required String userId,
    required String id,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/scan_history').replace(
      queryParameters: {
        'select': '*',
        'id': 'eq.$id',
        'user_id': 'eq.$userId',
        'limit': '1',
      },
    );
    final req = http.Request('GET', uri)..headers.addAll(_userHeaders(accessToken));
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    if (decoded is List && decoded.isNotEmpty) {
      return decoded.first as Map<String, dynamic>;
    }
    return null;
  }

  Future<bool> deleteScanHistoryById({
    required String accessToken,
    required String userId,
    required String id,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/scan_history').replace(
      queryParameters: {
        'id': 'eq.$id',
        'user_id': 'eq.$userId',
      },
    );
    final req = http.Request('DELETE', uri)
      ..headers.addAll(_userHeaders(accessToken, prefer: 'return=representation'));
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    return decoded is List && decoded.isNotEmpty;
  }

  Future<int> clearScanHistory({
    required String accessToken,
    required String userId,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/scan_history').replace(
      queryParameters: {'user_id': 'eq.$userId'},
    );
    final req = http.Request('DELETE', uri)
      ..headers.addAll(_userHeaders(accessToken, prefer: 'return=representation'));
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    return decoded is List ? decoded.length : 0;
  }

  Future<Map<String, dynamic>> getOrCreateProfile({
    required String accessToken,
    required String userId,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/user_profiles').replace(
      queryParameters: {'user_id': 'eq.$userId', 'limit': '1'},
    );
    final req = http.Request('GET', uri)..headers.addAll(_userHeaders(accessToken));
    final resp = await _send(req);
    if (resp.statusCode == 200) {
      final decoded = jsonDecode(resp.body);
      if (decoded is List && decoded.isNotEmpty) {
        return decoded.first as Map<String, dynamic>;
      }
    }
    return {
      'user_id': userId,
      'display_name': null,
      'preferred_language': 'en',
    };
  }

  Future<Map<String, dynamic>> upsertProfile({
    required String accessToken,
    required String userId,
    String? displayName,
    String preferredLanguage = 'en',
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/user_profiles');
    final req = http.Request('POST', uri)
      ..headers.addAll(
        _userHeaders(
          accessToken,
          prefer: 'resolution=merge-duplicates,return=representation',
        ),
      )
      ..body = jsonEncode({
        'user_id': userId,
        'display_name': displayName?.trim().isEmpty == true
            ? null
            : displayName?.trim(),
        'preferred_language': const {'en', 'hi', 'te'}.contains(preferredLanguage)
            ? preferredLanguage
            : 'en',
      });
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    if (decoded is List && decoded.isNotEmpty) {
      return decoded.first as Map<String, dynamic>;
    }
    return {
      'user_id': userId,
      'display_name': displayName,
      'preferred_language': preferredLanguage,
    };
  }

  Future<Map<String, dynamic>> getPrivacyPreferences({
    required String accessToken,
    required String userId,
  }) async {
    final uri =
        Uri.parse('${_baseUrl()}/rest/v1/user_privacy_preferences').replace(
      queryParameters: {'user_id': 'eq.$userId', 'limit': '1'},
    );
    final req = http.Request('GET', uri)..headers.addAll(_userHeaders(accessToken));
    final resp = await _send(req);
    if (resp.statusCode == 200) {
      final decoded = jsonDecode(resp.body);
      if (decoded is List && decoded.isNotEmpty) {
        return decoded.first as Map<String, dynamic>;
      }
    }
    return {
      'user_id': userId,
      'save_scan_history_default': false,
      'crowdshield_opt_in_default': false,
      'offline_mode_preferred': false,
    };
  }

  Future<Map<String, dynamic>> upsertPrivacyPreferences({
    required String accessToken,
    required String userId,
    required bool saveScanHistoryDefault,
    required bool crowdShieldOptInDefault,
    required bool offlineModePreferred,
  }) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/user_privacy_preferences');
    final req = http.Request('POST', uri)
      ..headers.addAll(
        _userHeaders(
          accessToken,
          prefer: 'resolution=merge-duplicates,return=representation',
        ),
      )
      ..body = jsonEncode({
        'user_id': userId,
        'save_scan_history_default': saveScanHistoryDefault,
        'crowdshield_opt_in_default': crowdShieldOptInDefault,
        'offline_mode_preferred': offlineModePreferred,
      });
    final resp = await _send(req);
    _checkError(resp);
    final decoded = jsonDecode(resp.body);
    if (decoded is List && decoded.isNotEmpty) {
      return decoded.first as Map<String, dynamic>;
    }
    return {
      'user_id': userId,
      'save_scan_history_default': saveScanHistoryDefault,
      'crowdshield_opt_in_default': crowdShieldOptInDefault,
      'offline_mode_preferred': offlineModePreferred,
    };
  }
}
