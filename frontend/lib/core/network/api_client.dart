import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/core/security/local_message_analyzer.dart';
import 'package:kshitij_v/core/security/local_url_analyzer.dart';
import 'package:kshitij_v/shared/models/models.dart';

class ApiFailure implements Exception {
  const ApiFailure(this.message, {this.statusCode});
  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

class KshitijApiClient {
  KshitijApiClient({Dio? dio, String? baseUrl})
      : _dio = dio ??
            Dio(
              BaseOptions(
                baseUrl: baseUrl ?? AppConfig.apiBaseUrl,
                connectTimeout: const Duration(seconds: 6),
                receiveTimeout: const Duration(seconds: 15),
                headers: const {'Accept': 'application/json'},
              ),
            );

  final Dio _dio;

  Future<HealthStatus> checkHealth() async {
    try {
      final resp = await _dio.get<Map<String, dynamic>>('/api/v1/health');
      if (resp.statusCode == 200 && resp.data != null) {
        return HealthStatus.fromJson(resp.data!);
      }
      return const HealthStatus(isOnline: false);
    } on DioException {
      return const HealthStatus(isOnline: false);
    }
  }

  /// Analyze a suspicious message via Dart Frog API.
  /// Automatically falls back to clearly labeled offline local heuristics if unreachable.
  Future<ScanResult> scanMessage({
    required String message,
    required String messageType,
    required String language,
    bool forceOffline = false,
  }) async {
    if (forceOffline) {
      return LocalMessageAnalyzer.analyze(message);
    }
    try {
      final resp = await _dio.post<Map<String, dynamic>>(
        '/api/v1/scan',
        data: {
          'message': message,
          'message_type': messageType,
          'language': language,
          'consent': true,
        },
      );
      return ScanResult.fromMessageJson(
        resp.data ?? const {},
        originalText: message,
      );
    } on DioException catch (e) {
      if (_isOfflineError(e)) {
        return LocalMessageAnalyzer.analyze(message);
      }
      throw ApiFailure(
        _extractMessage(e, 'Message analysis failed.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  /// Zero-fetch URL inspection via Dart Frog API with offline fallback.
  Future<ScanResult> checkUrl({
    required String url,
    bool externalLookupConsent = false,
    bool forceOffline = false,
  }) async {
    if (forceOffline) {
      return LocalUrlAnalyzer.analyze(url);
    }
    try {
      final resp = await _dio.post<Map<String, dynamic>>(
        '/api/v1/url-check',
        data: {
          'url': url,
          'consent': true,
          'external_lookup_consent': externalLookupConsent,
        },
      );
      return ScanResult.fromUrlJson(resp.data ?? const {});
    } on DioException catch (e) {
      if (_isOfflineError(e)) {
        return LocalUrlAnalyzer.analyze(url);
      }
      throw ApiFailure(
        _extractMessage(e, 'URL inspection failed.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  /// Upload screenshot bytes strictly in memory for local server-side stdin OCR.
  Future<({ScanResult? analysis, String extractedText, bool ocrSucceeded, List<String> warnings})>
      scanScreenshot({
    required Uint8List bytes,
    required String filename,
    required String language,
    bool communityConsent = false,
    String? accessToken,
  }) async {
    try {
      final form = FormData.fromMap({
        'file': MultipartFile.fromBytes(bytes, filename: filename),
        'consent': 'true',
        'language': language,
        if (communityConsent) 'community_consent': 'true',
      });
      final resp = await _dio.post<Map<String, dynamic>>(
        '/api/v1/screenshot-scan',
        data: form,
        options: Options(
          headers: {
            if (communityConsent && accessToken != null)
              'Authorization': 'Bearer $accessToken',
          },
        ),
      );
      final data = resp.data ?? const {};
      final ocr = data['ocr'] as Map<String, dynamic>? ?? {};
      final extracted = ocr['extracted_text']?.toString() ?? '';
      final succeeded = ocr['ocr_succeeded'] == true;
      final warnings = (ocr['warnings'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList();
      final analysisJson = data['analysis'] as Map<String, dynamic>?;
      final analysis = analysisJson != null
          ? ScanResult.fromMessageJson(
              analysisJson,
              originalText: extracted,
              scanType: 'screenshot',
            )
          : null;
      return (
        analysis: analysis,
        extractedText: extracted,
        ocrSucceeded: succeeded,
        warnings: warnings,
      );
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(
          e,
          _isOfflineError(e)
              ? 'Backend OCR server is unreachable. Check connection or paste the screenshot text manually into Message Scanner for offline analysis.'
              : 'Screenshot analysis failed.',
        ),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<CrowdShieldStats> fetchCrowdShieldStats() async {
    try {
      final resp = await _dio.get<Map<String, dynamic>>(
        '/api/v1/crowdshield/stats',
      );
      return CrowdShieldStats.fromJson(resp.data ?? const {});
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not load CrowdShield statistics.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<List<CrowdShieldCluster>> fetchCrowdShieldClusters({
    int limit = 20,
    int offset = 0,
  }) async {
    try {
      final resp = await _dio.get<Map<String, dynamic>>(
        '/api/v1/crowdshield/clusters',
        queryParameters: {'limit': limit, 'offset': offset},
      );
      final items = resp.data?['items'] as List<dynamic>? ?? const [];
      return items
          .whereType<Map<String, dynamic>>()
          .map(CrowdShieldCluster.fromJson)
          .toList();
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not load CrowdShield community patterns.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<Map<String, dynamic>> contributeToCrowdShield({
    required String message,
    required String language,
    required String accessToken,
  }) async {
    try {
      final resp = await _dio.post<Map<String, dynamic>>(
        '/api/v1/crowdshield/contribute',
        data: {
          'message': message,
          'language': language,
          'community_consent': true,
          'source_type': 'text_scan',
        },
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      return resp.data ?? const {};
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not submit CrowdShield contribution.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<void> submitCrowdShieldFeedback({
    required String clusterId,
    required String accessToken,
    bool? warningHelpful,
    bool? helpedRecognizeScam,
    bool? avoidedSuspiciousAction,
  }) async {
    try {
      await _dio.post<Map<String, dynamic>>(
        '/api/v1/crowdshield/feedback',
        data: {
          'cluster_id': clusterId,
          if (warningHelpful != null) 'warning_helpful': warningHelpful,
          if (helpedRecognizeScam != null)
            'helped_recognize_scam': helpedRecognizeScam,
          if (avoidedSuspiciousAction != null)
            'avoided_suspicious_action': avoidedSuspiciousAction,
        },
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not submit community impact feedback.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<Map<String, dynamic>> deleteMyCrowdShieldContributions({
    required String accessToken,
  }) async {
    try {
      final resp = await _dio.delete<Map<String, dynamic>>(
        '/api/v1/crowdshield/my-contributions',
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      return resp.data ?? const {};
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not delete your CrowdShield contributions.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<List<Map<String, dynamic>>> fetchRemoteHistory({
    required String accessToken,
  }) async {
    try {
      final resp = await _dio.get<Map<String, dynamic>>(
        '/api/v1/history',
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      final items = resp.data?['items'] as List<dynamic>? ?? const [];
      return items.whereType<Map<String, dynamic>>().toList();
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not load cloud scan history.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<Map<String, dynamic>> fetchProfile({
    required String accessToken,
  }) async {
    try {
      final resp = await _dio.get<Map<String, dynamic>>(
        '/api/v1/profile',
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      return resp.data ?? const {};
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not load account profile.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<Map<String, dynamic>> updateProfile({
    required String accessToken,
    String? displayName,
    required String preferredLanguage,
  }) async {
    try {
      final resp = await _dio.patch<Map<String, dynamic>>(
        '/api/v1/profile',
        data: {
          'display_name': displayName,
          'preferred_language': preferredLanguage,
        },
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      return resp.data ?? const {};
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not update account profile.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  Future<Map<String, dynamic>> updatePrivacyPrefs({
    required String accessToken,
    required bool saveScanHistoryDefault,
    required bool crowdShieldOptInDefault,
    required bool offlineModePreferred,
  }) async {
    try {
      final resp = await _dio.patch<Map<String, dynamic>>(
        '/api/v1/privacy',
        data: {
          'save_scan_history_default': saveScanHistoryDefault,
          'crowdshield_opt_in_default': crowdShieldOptInDefault,
          'offline_mode_preferred': offlineModePreferred,
        },
        options: Options(headers: {'Authorization': 'Bearer $accessToken'}),
      );
      return resp.data ?? const {};
    } on DioException catch (e) {
      throw ApiFailure(
        _extractMessage(e, 'Could not sync privacy preferences.'),
        statusCode: e.response?.statusCode,
      );
    }
  }

  bool _isOfflineError(DioException e) {
    return e.type == DioExceptionType.connectionError ||
        e.type == DioExceptionType.connectionTimeout ||
        e.type == DioExceptionType.receiveTimeout ||
        e.type == DioExceptionType.sendTimeout;
  }

  String _extractMessage(DioException e, String fallback) {
    final data = e.response?.data;
    if (data is Map<String, dynamic>) {
      final msg = data['message'];
      if (msg is String && msg.trim().isNotEmpty) return msg;
    }
    return fallback;
  }
}
