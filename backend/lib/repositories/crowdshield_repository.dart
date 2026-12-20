import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/logger.dart';

class CrowdShieldRepositoryError implements Exception {
  const CrowdShieldRepositoryError(this.message);
  final String message;
  @override
  String toString() => message;
}

class CrowdShieldNotConfiguredError extends CrowdShieldRepositoryError {
  const CrowdShieldNotConfiguredError(super.message);
}

class CrowdShieldNotFoundError extends CrowdShieldRepositoryError {
  const CrowdShieldNotFoundError(super.message);
}

class CrowdShieldConflictError extends CrowdShieldRepositoryError {
  const CrowdShieldConflictError(super.message);
}

class CrowdShieldInvalidOperationError extends CrowdShieldRepositoryError {
  const CrowdShieldInvalidOperationError(super.message);
}

class CrowdShieldUnavailableError extends CrowdShieldRepositoryError {
  const CrowdShieldUnavailableError(super.message);
}

class ClusterRecord {
  const ClusterRecord({
    required this.id,
    required this.hmacKeyVersion,
    required this.exactFingerprint,
    this.previousHmacKeyVersion,
    this.previousExactFingerprint,
    required this.templateSignature,
    required this.tokenSignature,
    required this.tacticSignature,
    required this.scamCategory,
    required this.riskLevel,
    required this.totalReports,
    required this.distinctUsers,
    required this.firstSeenAt,
    required this.lastSeenAt,
    this.status = 'active',
  });

  final String id;
  final int hmacKeyVersion;
  final String exactFingerprint;
  final int? previousHmacKeyVersion;
  final String? previousExactFingerprint;
  final String templateSignature;
  final List<String> tokenSignature;
  final List<String> tacticSignature;
  final String scamCategory;
  final String riskLevel;
  final int totalReports;
  final int distinctUsers;
  final DateTime firstSeenAt;
  final DateTime lastSeenAt;
  final String status;

  static ClusterRecord fromJson(Map<String, dynamic> row) {
    return ClusterRecord(
      id: row['id'].toString(),
      hmacKeyVersion: (row['hmac_key_version'] as num).toInt(),
      exactFingerprint: row['exact_fingerprint'].toString(),
      previousHmacKeyVersion: (row['previous_hmac_key_version'] as num?)?.toInt(),
      previousExactFingerprint: row['previous_exact_fingerprint']?.toString(),
      templateSignature: row['template_signature'].toString(),
      tokenSignature:
          (row['token_signature'] as List<dynamic>? ?? []).map((e) => e.toString()).toList(),
      tacticSignature:
          (row['tactic_signature'] as List<dynamic>? ?? []).map((e) => e.toString()).toList(),
      scamCategory: row['scam_category'].toString(),
      riskLevel: row['risk_level'].toString(),
      totalReports: (row['total_reports'] as num).toInt(),
      distinctUsers: (row['distinct_users'] as num).toInt(),
      firstSeenAt: DateTime.parse(row['first_seen_at'].toString()),
      lastSeenAt: DateTime.parse(row['last_seen_at'].toString()),
      status: row['status']?.toString() ?? 'active',
    );
  }
}

class PublicClusterRow {
  const PublicClusterRow({
    required this.id,
    required this.scamCategory,
    required this.riskLevel,
    required this.tacticSignature,
    required this.totalReports,
    required this.distinctUsers,
    required this.firstSeenAt,
    required this.lastSeenAt,
  });

  final String id;
  final String scamCategory;
  final String riskLevel;
  final List<String> tacticSignature;
  final int totalReports;
  final int distinctUsers;
  final DateTime firstSeenAt;
  final DateTime lastSeenAt;
}

abstract interface class CrowdShieldRepository {
  Future<ClusterRecord?> findByExactFingerprint({
    required int keyVersion,
    required String exactFingerprint,
    int? previousKeyVersion,
    String? previousExactFingerprint,
  });

  Future<List<ClusterRecord>> listActiveCandidates({required int limit});

  Future<Map<String, dynamic>> recordReport({
    required String userId,
    required int hmacKeyVersion,
    required String exactFingerprint,
    required String templateSignature,
    required List<String> tokenSignature,
    required List<String> tacticSignature,
    required String scamCategory,
    required String riskLevel,
    required String sourceType,
    required bool consentGranted,
    String? targetClusterId,
    required String matchType,
    double? similarityScore,
    required int cooldownSeconds,
  });

  Future<bool> rotateClusterFingerprint({
    required String clusterId,
    required int newKeyVersion,
    required String newExactFingerprint,
  });

  Future<Map<String, dynamic>> upsertFeedback({
    required String userId,
    required String clusterId,
    bool? warningHelpful,
    bool? helpedRecognizeScam,
    bool? avoidedSuspiciousAction,
  });

  Future<Map<String, dynamic>> deleteUserContributions({required String userId});

  Future<Map<String, dynamic>> getImpactStats({
    String? clusterId,
    required int minDistinctUsers,
  });

  Future<Map<String, dynamic>> getPublicStats({required int minDistinctUsers});

  Future<List<PublicClusterRow>> listPublicClusters({
    required int minDistinctUsers,
    required int limit,
    required int offset,
  });

  Future<PublicClusterRow?> getPublicClusterById({
    required String clusterId,
    required int minDistinctUsers,
  });
}

/// Backend-only Supabase PostgREST repository using `SUPABASE_SERVICE_ROLE_KEY`.
/// Never exposed to or instantiated in Flutter.
class SupabaseCrowdShieldRepository implements CrowdShieldRepository {
  SupabaseCrowdShieldRepository(this._settings, {http.Client? httpClient})
      : _client = httpClient;

  static const _logger = SafeLogger('kshitijv.crowdshield.db');
  static const _internalSelect =
      'id,hmac_key_version,exact_fingerprint,previous_hmac_key_version,'
      'previous_exact_fingerprint,template_signature,token_signature,'
      'tactic_signature,scam_category,risk_level,total_reports,'
      'distinct_users,first_seen_at,last_seen_at,status';
  static const _publicSelect =
      'id,scam_category,risk_level,tactic_signature,'
      'total_reports,distinct_users,first_seen_at,last_seen_at';

  final AppSettings _settings;
  final http.Client? _client;

  String _baseUrl() {
    if (!_settings.isCrowdShieldReady) {
      throw const CrowdShieldNotConfiguredError(
        'CrowdShield backend is not configured on this server.',
      );
    }
    return _settings.supabaseUrl!.trim().replaceAll(RegExp(r'/+$'), '');
  }

  Map<String, String> _headers() {
    final key = _settings.supabaseServiceRoleKey!.trim();
    // Modern Supabase sb_secret_* keys are non-JWT API keys and only require `apikey`.
    // Legacy service_role JWTs (starting with 'eyJ') also expect Authorization: Bearer.
    final isLegacyJwt = key.startsWith('eyJ');
    return {
      'apikey': key,
      if (isLegacyJwt) 'Authorization': 'Bearer $key',
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    };
  }

  Never _throwForError(http.Response resp) {
    var code = '';
    try {
      final decoded = jsonDecode(resp.body);
      if (decoded is Map<String, dynamic>) {
        code = decoded['code']?.toString() ?? '';
      }
    } catch (_) {}
    if (code == '23505' || resp.statusCode == 409) {
      throw const CrowdShieldConflictError(
        'Unique constraint conflict in CrowdShield store.',
      );
    }
    if (code == 'P0002') {
      throw const CrowdShieldNotFoundError(
        'Target CrowdShield cluster not found or not active.',
      );
    }
    if (code == '22023' || code == '55000' || code == '23514') {
      throw const CrowdShieldInvalidOperationError(
        'CrowdShield operation rejected by database policy.',
      );
    }
    _logger.warn('postgrest_error', {'status': resp.statusCode, 'code': code});
    throw const CrowdShieldUnavailableError(
      'CrowdShield database service is temporarily unavailable.',
    );
  }

  Future<dynamic> _rpc(String fnName, Map<String, dynamic> payload) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/rpc/$fnName');
    final client = _client ?? http.Client();
    final owns = _client == null;
    try {
      final req = http.Request('POST', uri)
        ..followRedirects = false
        ..headers.addAll(_headers())
        ..body = jsonEncode(payload);
      final streamed = await client.send(req).timeout(
            Duration(seconds: _settings.crowdShieldTimeoutSeconds),
          );
      final resp = await http.Response.fromStream(streamed);
      if (resp.statusCode >= 400) _throwForError(resp);
      return jsonDecode(resp.body);
    } on CrowdShieldRepositoryError {
      rethrow;
    } on TimeoutException {
      _logger.warn('rpc_timeout', {'fn': fnName});
      throw const CrowdShieldUnavailableError(
        'CrowdShield database request timed out.',
      );
    } on SocketException {
      _logger.warn('rpc_network_error', {'fn': fnName});
      throw const CrowdShieldUnavailableError(
        'Could not reach CrowdShield database.',
      );
    } finally {
      if (owns) client.close();
    }
  }

  Future<List<Map<String, dynamic>>> _get(
    String table,
    Map<String, String> params,
  ) async {
    final uri = Uri.parse('${_baseUrl()}/rest/v1/$table')
        .replace(queryParameters: params);
    final client = _client ?? http.Client();
    final owns = _client == null;
    try {
      final req = http.Request('GET', uri)
        ..followRedirects = false
        ..headers.addAll(_headers());
      final streamed = await client.send(req).timeout(
            Duration(seconds: _settings.crowdShieldTimeoutSeconds),
          );
      final resp = await http.Response.fromStream(streamed);
      if (resp.statusCode >= 400) _throwForError(resp);
      final decoded = jsonDecode(resp.body);
      if (decoded is List) {
        return decoded.whereType<Map<String, dynamic>>().toList();
      }
      return const [];
    } on CrowdShieldRepositoryError {
      rethrow;
    } on TimeoutException {
      throw const CrowdShieldUnavailableError(
        'CrowdShield database request timed out.',
      );
    } on SocketException {
      throw const CrowdShieldUnavailableError(
        'Could not reach CrowdShield database.',
      );
    } finally {
      if (owns) client.close();
    }
  }

  Future<ClusterRecord?> _lookupPair(int keyVersion, String exactFp) async {
    final rows = await _get('crowdshield_clusters', {
      'select': _internalSelect,
      'status': 'eq.active',
      'hmac_key_version': 'eq.$keyVersion',
      'exact_fingerprint': 'eq.$exactFp',
      'limit': '1',
    });
    if (rows.isNotEmpty) return ClusterRecord.fromJson(rows.first);

    final prevRows = await _get('crowdshield_clusters', {
      'select': _internalSelect,
      'status': 'eq.active',
      'previous_hmac_key_version': 'eq.$keyVersion',
      'previous_exact_fingerprint': 'eq.$exactFp',
      'limit': '1',
    });
    if (prevRows.isNotEmpty) return ClusterRecord.fromJson(prevRows.first);
    return null;
  }

  @override
  Future<ClusterRecord?> findByExactFingerprint({
    required int keyVersion,
    required String exactFingerprint,
    int? previousKeyVersion,
    String? previousExactFingerprint,
  }) async {
    final hit = await _lookupPair(keyVersion, exactFingerprint);
    if (hit != null) return hit;
    if (previousKeyVersion != null && previousExactFingerprint != null) {
      return _lookupPair(previousKeyVersion, previousExactFingerprint);
    }
    return null;
  }

  @override
  Future<List<ClusterRecord>> listActiveCandidates({required int limit}) async {
    final rows = await _get('crowdshield_clusters', {
      'select': _internalSelect,
      'status': 'eq.active',
      'order': 'last_seen_at.desc',
      'limit': (limit < 1 ? 1 : limit).toString(),
    });
    return rows.map(ClusterRecord.fromJson).toList();
  }

  @override
  Future<Map<String, dynamic>> recordReport({
    required String userId,
    required int hmacKeyVersion,
    required String exactFingerprint,
    required String templateSignature,
    required List<String> tokenSignature,
    required List<String> tacticSignature,
    required String scamCategory,
    required String riskLevel,
    required String sourceType,
    required bool consentGranted,
    String? targetClusterId,
    required String matchType,
    double? similarityScore,
    required int cooldownSeconds,
  }) async {
    final res = await _rpc('record_crowdshield_report', {
      'p_user_id': userId,
      'p_hmac_key_version': hmacKeyVersion,
      'p_exact_fingerprint': exactFingerprint,
      'p_template_signature': templateSignature,
      'p_token_signature': tokenSignature,
      'p_tactic_signature': tacticSignature,
      'p_scam_category': scamCategory,
      // Map CRITICAL to HIGH for DB CHECK constraint compatibility (LOW|MEDIUM|HIGH|INCONCLUSIVE)
      'p_risk_level': riskLevel == 'CRITICAL' ? 'HIGH' : riskLevel,
      'p_source_type': sourceType,
      'p_consent_granted': consentGranted,
      'p_target_cluster_id': targetClusterId,
      'p_match_type': matchType,
      'p_similarity_score': similarityScore != null
          ? double.parse(similarityScore.toStringAsFixed(3))
          : null,
      'p_cooldown_seconds': cooldownSeconds,
    });
    return (res as Map<String, dynamic>);
  }

  @override
  Future<bool> rotateClusterFingerprint({
    required String clusterId,
    required int newKeyVersion,
    required String newExactFingerprint,
  }) async {
    final res = await _rpc('rotate_crowdshield_cluster_fingerprint', {
      'p_cluster_id': clusterId,
      'p_new_key_version': newKeyVersion,
      'p_new_exact_fingerprint': newExactFingerprint,
    });
    return res == true;
  }

  @override
  Future<Map<String, dynamic>> upsertFeedback({
    required String userId,
    required String clusterId,
    bool? warningHelpful,
    bool? helpedRecognizeScam,
    bool? avoidedSuspiciousAction,
  }) async {
    final res = await _rpc('upsert_crowdshield_feedback', {
      'p_user_id': userId,
      'p_cluster_id': clusterId,
      'p_warning_helpful': warningHelpful,
      'p_helped_recognize_scam': helpedRecognizeScam,
      'p_avoided_suspicious_action': avoidedSuspiciousAction,
    });
    return (res as Map<String, dynamic>);
  }

  @override
  Future<Map<String, dynamic>> deleteUserContributions({
    required String userId,
  }) async {
    final res = await _rpc('delete_user_crowdshield_contributions', {
      'p_user_id': userId,
    });
    return (res as Map<String, dynamic>);
  }

  @override
  Future<Map<String, dynamic>> getImpactStats({
    String? clusterId,
    required int minDistinctUsers,
  }) async {
    final res = await _rpc('get_crowdshield_impact_stats', {
      'p_cluster_id': clusterId,
      'p_min_distinct_users': minDistinctUsers < 2 ? 2 : minDistinctUsers,
    });
    return (res as Map<String, dynamic>);
  }

  @override
  Future<Map<String, dynamic>> getPublicStats({
    required int minDistinctUsers,
  }) async {
    final res = await _rpc('get_crowdshield_public_stats', {
      'p_min_distinct_users': minDistinctUsers < 2 ? 2 : minDistinctUsers,
    });
    return (res as Map<String, dynamic>);
  }

  @override
  Future<List<PublicClusterRow>> listPublicClusters({
    required int minDistinctUsers,
    required int limit,
    required int offset,
  }) async {
    final threshold = minDistinctUsers < 2 ? 2 : minDistinctUsers;
    final rows = await _get('crowdshield_clusters', {
      'select': _publicSelect,
      'status': 'eq.active',
      'distinct_users': 'gte.$threshold',
      'order': 'last_seen_at.desc',
      'limit': limit.toString(),
      'offset': offset.toString(),
    });
    return rows.map(_toPublicRow).toList();
  }

  @override
  Future<PublicClusterRow?> getPublicClusterById({
    required String clusterId,
    required int minDistinctUsers,
  }) async {
    final threshold = minDistinctUsers < 2 ? 2 : minDistinctUsers;
    final rows = await _get('crowdshield_clusters', {
      'select': _publicSelect,
      'id': 'eq.$clusterId',
      'status': 'eq.active',
      'distinct_users': 'gte.$threshold',
      'limit': '1',
    });
    if (rows.isEmpty) return null;
    return _toPublicRow(rows.first);
  }

  PublicClusterRow _toPublicRow(Map<String, dynamic> r) => PublicClusterRow(
        id: r['id'].toString(),
        scamCategory: r['scam_category'].toString(),
        riskLevel: r['risk_level'].toString(),
        tacticSignature:
            (r['tactic_signature'] as List<dynamic>? ?? []).map((e) => e.toString()).toList(),
        totalReports: (r['total_reports'] as num).toInt(),
        distinctUsers: (r['distinct_users'] as num).toInt(),
        firstSeenAt: DateTime.parse(r['first_seen_at'].toString()),
        lastSeenAt: DateTime.parse(r['last_seen_at'].toString()),
      );
}
