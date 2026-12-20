import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:kshitij_v_backend/models/crowdshield_models.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:kshitij_v_backend/services/crowdshield/fingerprint.dart';
import 'package:kshitij_v_backend/services/crowdshield/similarity.dart';

const Map<String, int> _categoryPriority = {
  'credential_theft': 100,
  'authority_scam': 95,
  'advance_fee': 90,
  'job_scam': 85,
  'malware_install': 82,
  'payment_fraud': 80,
  'impersonation': 75,
  'bank_kyc': 75,
  'reward_lure': 70,
  'threat': 65,
  'malicious_link': 60,
  'secrecy': 55,
  'emotional_manipulation': 50,
  'social_engineering': 45,
  'urgency': 40,
  'scarcity': 35,
  'social_proof': 30,
  'general': 0,
};

String deriveScamCategory(ScanResponse analysis) {
  var best = 'general';
  var bestRank = -1;
  for (final item in analysis.evidence) {
    final cat = item.category;
    if (allowedScamCategories.contains(cat)) {
      final rank = _categoryPriority[cat] ?? 10;
      if (rank > bestRank) {
        best = cat;
        bestRank = rank;
      }
    }
  }
  return best;
}

class CrowdShieldService {
  CrowdShieldService(this._settings, this._repo);

  static const _logger = SafeLogger('kshitijv.crowdshield');

  final AppSettings _settings;
  final CrowdShieldRepository _repo;

  bool get isReady => _settings.isCrowdShieldReady;

  ({String secret, int version}) _requireReady() {
    if (!_settings.isCrowdShieldReady) {
      throw const CrowdShieldNotConfiguredError(
        'CrowdShield is disabled or not configured on this server.',
      );
    }
    return (
      secret: _settings.crowdShieldHmacSecret!.trim(),
      version: _settings.crowdShieldHmacKeyVersion,
    );
  }

  PreparedCrowdShieldPayload _preparePayload(
    String message,
    ScanResponse analysis,
  ) {
    final cfg = _requireReady();
    return buildOpaquePayload(
      message,
      tacticNames: analysis.detectedTactics.map((t) => t.name).toList(),
      riskLevel: analysis.riskLevel,
      secret: cfg.secret,
      keyVersion: cfg.version,
    );
  }

  ({int? version, String? fp}) _previousExactPair(String message) {
    if (!_settings.hasPreviousHmacConfig) return (version: null, fp: null);
    final canonical = canonicalizeExactText(message);
    final prevVer = _settings.crowdShieldPreviousHmacKeyVersion!;
    final prevFp = computeExactFingerprint(
      canonical,
      secret: _settings.crowdShieldPreviousHmacSecret!.trim(),
      keyVersion: prevVer,
    );
    return (version: prevVer, fp: prevFp);
  }

  Future<({String? matchType, ClusterRecord? cluster, double? score})>
      _findBestMatch(String message, PreparedCrowdShieldPayload payload) async {
    final prev = _previousExactPair(message);
    final exact = await _repo.findByExactFingerprint(
      keyVersion: payload.hmacKeyVersion,
      exactFingerprint: payload.exactFingerprint,
      previousKeyVersion: prev.version,
      previousExactFingerprint: prev.fp,
    );
    if (exact != null) {
      return (matchType: 'exact', cluster: exact, score: 1.0);
    }

    if (!payload.similarityEligible) {
      return (matchType: null, cluster: null, score: null);
    }

    final candidates = await _repo.listActiveCandidates(
      limit: _settings.crowdShieldMaxCandidateClusters,
    );
    ClusterRecord? bestCluster;
    var bestScore = 0.0;
    for (final c in candidates) {
      if (c.hmacKeyVersion != payload.hmacKeyVersion) continue;
      final scored = scoreSimilarity(
        payload,
        candidateTemplateSignature: c.templateSignature,
        candidateFeatureHashes: c.tokenSignature,
        candidateTactics: c.tacticSignature,
        threshold: _settings.crowdShieldSimilarityThreshold,
      );
      if (scored.matched && scored.compositeScore > bestScore) {
        bestCluster = c;
        bestScore = scored.compositeScore;
      }
    }
    if (bestCluster != null) {
      return (
        matchType: 'similar',
        cluster: bestCluster,
        score: double.parse(bestScore.toStringAsFixed(3)),
      );
    }
    return (matchType: null, cluster: null, score: null);
  }

  Future<CrowdShieldScanMatch> matchReadOnly({
    required String message,
    required ScanResponse analysis,
    bool failOpen = false,
  }) async {
    if (!isReady) {
      return const CrowdShieldScanMatch(
        status: 'unavailable',
        note:
            'CrowdShield community matching is currently disabled or not configured.',
      );
    }
    try {
      final payload = _preparePayload(message, analysis);
      final hit = await _findBestMatch(message, payload);
      final minUsers = _settings.crowdShieldMinPublicDistinctUsers < 2
          ? 2
          : _settings.crowdShieldMinPublicDistinctUsers;
      if (hit.cluster == null ||
          hit.cluster!.distinctUsers < minUsers ||
          hit.matchType == null) {
        return const CrowdShieldScanMatch(
          status: 'no_match',
          note:
              'No previously corroborated community pattern matched this message.',
        );
      }

      final impactRaw = await _repo.getImpactStats(
        clusterId: hit.cluster!.id,
        minDistinctUsers: minUsers,
      );
      return CrowdShieldScanMatch(
        status: 'matched',
        matchType: hit.matchType,
        similarityScore: hit.score,
        clusterId: hit.cluster!.id,
        scamCategory: hit.cluster!.scamCategory,
        riskLevel: hit.cluster!.riskLevel,
        tacticNames: hit.cluster!.tacticSignature,
        totalReports: hit.cluster!.totalReports,
        distinctUsers: hit.cluster!.distinctUsers,
        firstSeenAt: hit.cluster!.firstSeenAt,
        lastSeenAt: hit.cluster!.lastSeenAt,
        impact: CrowdShieldImpactStats.fromJson(impactRaw),
        note: hit.matchType == 'exact'
            ? 'Exact match with a community-reported scam pattern (observed encounter, not definitive proof).'
            : 'Similar to a community-reported scam pattern (${((hit.score ?? 0) * 100).round()}% similarity).',
      );
    } on CrowdShieldRepositoryError catch (exc) {
      if (!failOpen) rethrow;
      _logger.warn('match_unavailable', {'type': exc.runtimeType.toString()});
      return const CrowdShieldScanMatch(
        status: 'unavailable',
        note: 'CrowdShield community matching is temporarily unavailable.',
      );
    }
  }

  Future<CrowdShieldContributionResult> contribute({
    required String userId,
    required String message,
    required ScanResponse analysis,
    required String sourceType,
    required bool communityConsent,
  }) async {
    if (!communityConsent) {
      throw const CrowdShieldInvalidOperationError(
        'Explicit community contribution consent is required.',
      );
    }

    final payload = _preparePayload(message, analysis);
    final hit = await _findBestMatch(message, payload);
    final scamCategory = deriveScamCategory(analysis);

    final rpcRes = await _repo.recordReport(
      userId: userId,
      hmacKeyVersion: payload.hmacKeyVersion,
      exactFingerprint: payload.exactFingerprint,
      templateSignature: payload.templateSignature,
      tokenSignature: payload.featureHashes,
      tacticSignature: payload.tacticSignature,
      scamCategory: scamCategory,
      riskLevel: analysis.riskLevel,
      sourceType: sourceType,
      consentGranted: true,
      targetClusterId: hit.cluster?.id,
      matchType: hit.matchType ?? 'new',
      similarityScore: hit.score,
      cooldownSeconds: _settings.crowdShieldReportCooldownSeconds,
    );

    final minUsers = _settings.crowdShieldMinPublicDistinctUsers < 2
        ? 2
        : _settings.crowdShieldMinPublicDistinctUsers;
    final distinctUsers = (rpcRes['distinct_users'] as num).toInt();
    final visible = distinctUsers >= minUsers;
    var note = visible
        ? 'Your anonymized report was recorded and meets the public corroboration threshold (>= $minUsers distinct users).'
        : 'Your anonymized report was recorded privately. It will appear publicly only after at least $minUsers distinct users report this pattern.';
    if (rpcRes['report_recorded'] != true) {
      note =
          'You recently reported this pattern — repeat cooldown prevented duplicate count inflation. $note';
    }

    _logger.info('contribution_processed', {
      'match': rpcRes['match_type'],
      'source': sourceType,
      'recorded': rpcRes['report_recorded'],
      'new_distinct': rpcRes['is_new_distinct_user'],
    });

    return CrowdShieldContributionResult(
      clusterId: rpcRes['cluster_id'].toString(),
      matchType: rpcRes['match_type'].toString(),
      reportRecorded: rpcRes['report_recorded'] == true,
      isNewDistinctUser: rpcRes['is_new_distinct_user'] == true,
      sourceType: sourceType,
      scamCategory: rpcRes['scam_category'].toString(),
      riskLevel: rpcRes['risk_level'].toString(),
      tacticNames: (rpcRes['tactic_signature'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      totalReports: (rpcRes['total_reports'] as num).toInt(),
      distinctUsers: distinctUsers,
      firstSeenAt: DateTime.parse(rpcRes['first_seen_at'].toString()),
      lastSeenAt: DateTime.parse(rpcRes['last_seen_at'].toString()),
      visiblePublicly: visible,
      note: note,
    );
  }

  /// Safely rotate a cluster's HMAC key version and exact fingerprint.
  /// Never overwrites another cluster on unique-constraint (23505) collision.
  Future<String> safeRotateClusterKey({
    required String clusterId,
    required int newKeyVersion,
    required String newExactFingerprint,
  }) async {
    _requireReady();
    try {
      final updated = await _repo.rotateClusterFingerprint(
        clusterId: clusterId,
        newKeyVersion: newKeyVersion,
        newExactFingerprint: newExactFingerprint,
      );
      return updated ? 'rotated' : 'not_found';
    } on CrowdShieldConflictError {
      _logger.warn('hmac_rotation_collision', {
        'cluster_prefix': clusterId.length >= 8 ? clusterId.substring(0, 8) : clusterId,
        'new_version': newKeyVersion,
      });
      return 'collision';
    }
  }

  Future<CrowdShieldFeedbackResponse> submitFeedback({
    required String userId,
    required String clusterId,
    bool? warningHelpful,
    bool? helpedRecognizeScam,
    bool? avoidedSuspiciousAction,
  }) async {
    _requireReady();
    final res = await _repo.upsertFeedback(
      userId: userId,
      clusterId: clusterId,
      warningHelpful: warningHelpful,
      helpedRecognizeScam: helpedRecognizeScam,
      avoidedSuspiciousAction: avoidedSuspiciousAction,
    );
    return CrowdShieldFeedbackResponse(
      clusterId: res['cluster_id'].toString(),
      warningHelpful: res['warning_helpful'] as bool?,
      helpedRecognizeScam: res['helped_recognize_scam'] as bool?,
      avoidedSuspiciousAction: res['avoided_suspicious_action'] as bool?,
      updatedAt: DateTime.parse(res['updated_at'].toString()),
    );
  }

  Future<CrowdShieldDeleteContributionsResponse> deleteMyContributions({
    required String userId,
  }) async {
    _requireReady();
    final res = await _repo.deleteUserContributions(userId: userId);
    return CrowdShieldDeleteContributionsResponse.fromJson(res);
  }

  Future<CrowdShieldStatsResponse> getPublicStats() async {
    _requireReady();
    final minUsers = _settings.crowdShieldMinPublicDistinctUsers < 2
        ? 2
        : _settings.crowdShieldMinPublicDistinctUsers;
    final res = await _repo.getPublicStats(minDistinctUsers: minUsers);
    return CrowdShieldStatsResponse.fromJson(res);
  }

  Future<CrowdShieldClusterListResponse> listPublicClusters({
    int limit = 20,
    int offset = 0,
  }) async {
    _requireReady();
    final minUsers = _settings.crowdShieldMinPublicDistinctUsers < 2
        ? 2
        : _settings.crowdShieldMinPublicDistinctUsers;
    final bLimit = limit.clamp(1, 50);
    final bOffset = offset < 0 ? 0 : offset;
    final rows = await _repo.listPublicClusters(
      minDistinctUsers: minUsers,
      limit: bLimit,
      offset: bOffset,
    );
    final items = <CrowdShieldClusterSummary>[];
    for (final row in rows) {
      final impactRaw = await _repo.getImpactStats(
        clusterId: row.id,
        minDistinctUsers: minUsers,
      );
      items.add(
        CrowdShieldClusterSummary(
          clusterId: row.id,
          scamCategory: row.scamCategory,
          riskLevel: row.riskLevel,
          tacticNames: row.tacticSignature,
          totalReports: row.totalReports,
          distinctUsers: row.distinctUsers,
          firstSeenAt: row.firstSeenAt,
          lastSeenAt: row.lastSeenAt,
          impact: CrowdShieldImpactStats.fromJson(impactRaw),
        ),
      );
    }
    return CrowdShieldClusterListResponse(
      minDistinctUsersThreshold: minUsers,
      limit: bLimit,
      offset: bOffset,
      items: items,
    );
  }

  Future<CrowdShieldClusterSummary?> getPublicClusterDetail(
    String clusterId,
  ) async {
    _requireReady();
    final minUsers = _settings.crowdShieldMinPublicDistinctUsers < 2
        ? 2
        : _settings.crowdShieldMinPublicDistinctUsers;
    final row = await _repo.getPublicClusterById(
      clusterId: clusterId,
      minDistinctUsers: minUsers,
    );
    if (row == null) return null;
    final impactRaw = await _repo.getImpactStats(
      clusterId: row.id,
      minDistinctUsers: minUsers,
    );
    return CrowdShieldClusterSummary(
      clusterId: row.id,
      scamCategory: row.scamCategory,
      riskLevel: row.riskLevel,
      tacticNames: row.tacticSignature,
      totalReports: row.totalReports,
      distinctUsers: row.distinctUsers,
      firstSeenAt: row.firstSeenAt,
      lastSeenAt: row.lastSeenAt,
      impact: CrowdShieldImpactStats.fromJson(impactRaw),
    );
  }
}
