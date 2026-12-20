import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:kshitij_v_backend/security/rate_limiter.dart';
import 'package:kshitij_v_backend/services/analysis/message_analyzer.dart';
import 'package:kshitij_v_backend/services/crowdshield/crowdshield_service.dart';
import 'package:kshitij_v_backend/services/crowdshield/fingerprint.dart';
import 'package:kshitij_v_backend/services/crowdshield/privacy.dart';
import 'package:kshitij_v_backend/services/crowdshield/similarity.dart';
import 'package:test/test.dart';

/// In-memory fake mirroring Supabase RPC corroboration semantics for unit tests.
class _FakeCrowdShieldRepo implements CrowdShieldRepository {
  final Map<String, ClusterRecord> clusters = {};
  final List<({String clusterId, String userId, DateTime at})> reports = [];
  final Map<String, ({bool? wh, bool? hrs, bool? asa})> feedback = {};
  int _seq = 1;

  @override
  Future<ClusterRecord?> findByExactFingerprint({
    required int keyVersion,
    required String exactFingerprint,
    int? previousKeyVersion,
    String? previousExactFingerprint,
  }) async {
    for (final c in clusters.values) {
      if (c.hmacKeyVersion == keyVersion &&
          c.exactFingerprint == exactFingerprint) {
        return c;
      }
    }
    return null;
  }

  @override
  Future<List<ClusterRecord>> listActiveCandidates({required int limit}) async {
    return clusters.values.take(limit).toList();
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
    if (!consentGranted) throw ArgumentError('consent required');
    var cluster = targetClusterId != null ? clusters[targetClusterId] : null;
    var effectiveMatch = matchType;
    if (cluster == null) {
      final id = '00000000-0000-4000-8000-${(_seq++).toString().padLeft(12, '0')}';
      final now = DateTime.now().toUtc();
      cluster = ClusterRecord(
        id: id,
        hmacKeyVersion: hmacKeyVersion,
        exactFingerprint: exactFingerprint,
        templateSignature: templateSignature,
        tokenSignature: tokenSignature,
        tacticSignature: tacticSignature,
        scamCategory: scamCategory,
        riskLevel: riskLevel,
        totalReports: 0,
        distinctUsers: 0,
        firstSeenAt: now,
        lastSeenAt: now,
      );
      clusters[id] = cluster;
      effectiveMatch = 'new';
    }
    final isNewDistinct = !reports
        .any((r) => r.clusterId == cluster!.id && r.userId == userId);
    final recent = !isNewDistinct &&
        cooldownSeconds > 0 &&
        reports.any((r) =>
            r.clusterId == cluster!.id &&
            r.userId == userId &&
            DateTime.now().toUtc().difference(r.at).inSeconds < cooldownSeconds);

    var recorded = false;
    if (isNewDistinct || !recent) {
      reports.add((clusterId: cluster.id, userId: userId, at: DateTime.now().toUtc()));
      recorded = true;
    }

    final clusterReports = reports.where((r) => r.clusterId == cluster!.id).toList();
    final distinct = clusterReports.map((r) => r.userId).toSet().length;
    cluster = ClusterRecord(
      id: cluster.id,
      hmacKeyVersion: cluster.hmacKeyVersion,
      exactFingerprint: cluster.exactFingerprint,
      templateSignature: cluster.templateSignature,
      tokenSignature: cluster.tokenSignature,
      tacticSignature: cluster.tacticSignature,
      scamCategory: cluster.scamCategory,
      riskLevel: cluster.riskLevel,
      totalReports: clusterReports.length,
      distinctUsers: distinct,
      firstSeenAt: cluster.firstSeenAt,
      lastSeenAt: DateTime.now().toUtc(),
    );
    clusters[cluster.id] = cluster;

    return {
      'cluster_id': cluster.id,
      'match_type': effectiveMatch,
      'report_recorded': recorded,
      'is_new_distinct_user': isNewDistinct,
      'scam_category': cluster.scamCategory,
      'risk_level': cluster.riskLevel,
      'tactic_signature': cluster.tacticSignature,
      'total_reports': cluster.totalReports,
      'distinct_users': cluster.distinctUsers,
      'first_seen_at': cluster.firstSeenAt.toIso8601String(),
      'last_seen_at': cluster.lastSeenAt.toIso8601String(),
    };
  }

  @override
  Future<bool> rotateClusterFingerprint({
    required String clusterId,
    required int newKeyVersion,
    required String newExactFingerprint,
  }) async {
    final existing = clusters[clusterId];
    if (existing == null) return false;
    final collision = clusters.values.any((c) =>
        c.id != clusterId &&
        c.hmacKeyVersion == newKeyVersion &&
        c.exactFingerprint == newExactFingerprint);
    if (collision) {
      throw const CrowdShieldConflictError('collision');
    }
    clusters[clusterId] = ClusterRecord(
      id: existing.id,
      hmacKeyVersion: newKeyVersion,
      exactFingerprint: newExactFingerprint,
      previousHmacKeyVersion: existing.hmacKeyVersion,
      previousExactFingerprint: existing.exactFingerprint,
      templateSignature: existing.templateSignature,
      tokenSignature: existing.tokenSignature,
      tacticSignature: existing.tacticSignature,
      scamCategory: existing.scamCategory,
      riskLevel: existing.riskLevel,
      totalReports: existing.totalReports,
      distinctUsers: existing.distinctUsers,
      firstSeenAt: existing.firstSeenAt,
      lastSeenAt: existing.lastSeenAt,
    );
    return true;
  }

  @override
  Future<Map<String, dynamic>> upsertFeedback({
    required String userId,
    required String clusterId,
    bool? warningHelpful,
    bool? helpedRecognizeScam,
    bool? avoidedSuspiciousAction,
  }) async {
    final key = '$clusterId:$userId';
    final prev = feedback[key];
    feedback[key] = (
      wh: warningHelpful ?? prev?.wh,
      hrs: helpedRecognizeScam ?? prev?.hrs,
      asa: avoidedSuspiciousAction ?? prev?.asa,
    );
    return {
      'cluster_id': clusterId,
      'warning_helpful': feedback[key]!.wh,
      'helped_recognize_scam': feedback[key]!.hrs,
      'avoided_suspicious_action': feedback[key]!.asa,
      'updated_at': DateTime.now().toUtc().toIso8601String(),
    };
  }

  @override
  Future<Map<String, dynamic>> deleteUserContributions({
    required String userId,
  }) async {
    final affected = reports.where((r) => r.userId == userId).map((r) => r.clusterId).toSet();
    final beforeReports = reports.length;
    reports.removeWhere((r) => r.userId == userId);
    final deletedReports = beforeReports - reports.length;
    var removedClusters = 0;
    for (final cid in affected) {
      final rem = reports.where((r) => r.clusterId == cid).toList();
      if (rem.isEmpty) {
        clusters.remove(cid);
        removedClusters++;
      } else {
        final c = clusters[cid]!;
        clusters[cid] = ClusterRecord(
          id: c.id,
          hmacKeyVersion: c.hmacKeyVersion,
          exactFingerprint: c.exactFingerprint,
          templateSignature: c.templateSignature,
          tokenSignature: c.tokenSignature,
          tacticSignature: c.tacticSignature,
          scamCategory: c.scamCategory,
          riskLevel: c.riskLevel,
          totalReports: rem.length,
          distinctUsers: rem.map((r) => r.userId).toSet().length,
          firstSeenAt: c.firstSeenAt,
          lastSeenAt: c.lastSeenAt,
        );
      }
    }
    return {
      'reports_deleted': deletedReports,
      'feedback_deleted': 0,
      'clusters_affected': affected.length,
      'clusters_removed': removedClusters,
    };
  }

  @override
  Future<Map<String, dynamic>> getImpactStats({
    String? clusterId,
    required int minDistinctUsers,
  }) async {
    return {
      'warning_helpful': {'suppressed': true},
      'helped_recognize_scam': {'suppressed': true},
      'avoided_suspicious_action': {'suppressed': true},
    };
  }

  @override
  Future<Map<String, dynamic>> getPublicStats({
    required int minDistinctUsers,
  }) async {
    final pub = clusters.values.where((c) => c.distinctUsers >= minDistinctUsers).toList();
    return {
      'min_distinct_users_threshold': minDistinctUsers,
      'active_patterns': pub.length,
      'total_reports': pub.fold<int>(0, (s, c) => s + c.totalReports),
      'distinct_contributors': reports
          .where((r) => pub.any((c) => c.id == r.clusterId))
          .map((r) => r.userId)
          .toSet()
          .length,
      'top_categories': const <Map<String, dynamic>>[],
      'top_tactics': const <Map<String, dynamic>>[],
      'impact': {
        'warning_helpful': {'suppressed': true},
        'helped_recognize_scam': {'suppressed': true},
        'avoided_suspicious_action': {'suppressed': true},
      },
    };
  }

  @override
  Future<List<PublicClusterRow>> listPublicClusters({
    required int minDistinctUsers,
    required int limit,
    required int offset,
  }) async {
    return clusters.values
        .where((c) => c.distinctUsers >= minDistinctUsers)
        .skip(offset)
        .take(limit)
        .map((c) => PublicClusterRow(
              id: c.id,
              scamCategory: c.scamCategory,
              riskLevel: c.riskLevel,
              tacticSignature: c.tacticSignature,
              totalReports: c.totalReports,
              distinctUsers: c.distinctUsers,
              firstSeenAt: c.firstSeenAt,
              lastSeenAt: c.lastSeenAt,
            ))
        .toList();
  }

  @override
  Future<PublicClusterRow?> getPublicClusterById({
    required String clusterId,
    required int minDistinctUsers,
  }) async {
    final c = clusters[clusterId];
    if (c == null || c.distinctUsers < minDistinctUsers) return null;
    return PublicClusterRow(
      id: c.id,
      scamCategory: c.scamCategory,
      riskLevel: c.riskLevel,
      tacticSignature: c.tacticSignature,
      totalReports: c.totalReports,
      distinctUsers: c.distinctUsers,
      firstSeenAt: c.firstSeenAt,
      lastSeenAt: c.lastSeenAt,
    );
  }
}

void main() {
  const testSecret =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const analyzer = MockRuleMessageAnalyzer();

  group('CrowdShield privacy & HMAC security', () {
    test('domain-separated HMAC digests never contain raw message text or PII', () {
      const msg =
          'Dear Ramesh Kumar, pay Rs 499 to scammer@upi or call +91 9876543210 immediately to unlock your bank KYC account!';
      final scrubbed = scrubTextForSimilarity(msg, riskLevel: 'HIGH');
      expect(scrubbed.scrubbedText, isNot(contains('ramesh')));
      expect(scrubbed.scrubbedText, isNot(contains('scammer@upi')));
      expect(scrubbed.scrubbedText, isNot(contains('9876543210')));

      final payload = buildOpaquePayload(
        msg,
        tacticNames: const ['Urgency & Pressure'],
        riskLevel: 'HIGH',
        secret: testSecret,
        keyVersion: 1,
      );
      expect(payload.exactFingerprint.length, equals(64));
      expect(payload.templateSignature.length, equals(64));
      expect(payload.exactFingerprint, isNot(equals(payload.templateSignature)));
      expect(payload.featureHashes.every((h) => h.startsWith('w:') || h.startsWith('g:')), isTrue);
    });

    test('canonicalization strips zero-width chars and collapses whitespace', () {
      final a = canonicalizeExactText('  URGENT\u200b   KYC   Update!! ');
      final b = canonicalizeExactText('urgent kyc update');
      expect(a, equals(b));
    });

    test('single user (even repeated reports) cannot make a pattern publicly visible', () async {
      final repo = _FakeCrowdShieldRepo();
      final settings = const AppSettings(
        crowdShieldEnabled: true,
        supabaseUrl: 'https://example.supabase.co',
        supabaseServiceRoleKey: 'dummy-server-key',
        crowdShieldHmacSecret: testSecret,
        crowdShieldMinPublicDistinctUsers: 2,
        crowdShieldReportCooldownSeconds: 0,
      );
      final svc = CrowdShieldService(settings, repo);
      const scam =
          'URGENT: Your bank account will be blocked immediately. Pay Rs 499 registration fee to verify KYC at http://bit.ly/x1234';
      final analysis = analyzer.analyze(const ScanRequest(message: scam, consent: true));

      final r1 = await svc.contribute(
        userId: 'user-a',
        message: scam,
        analysis: analysis,
        sourceType: 'text_scan',
        communityConsent: true,
      );
      expect(r1.visiblePublicly, isFalse);
      expect(r1.distinctUsers, equals(1));

      // Repeat by SAME user MUST NOT satisfy >= 2 distinct users!
      final r2 = await svc.contribute(
        userId: 'user-a',
        message: scam,
        analysis: analysis,
        sourceType: 'text_scan',
        communityConsent: true,
      );
      expect(r2.visiblePublicly, isFalse);
      expect(r2.distinctUsers, equals(1));
      expect((await svc.listPublicClusters()).items, isEmpty);
      expect((await svc.matchReadOnly(message: scam, analysis: analysis)).status, equals('no_match'));

      // Second INDEPENDENT user corroborates -> becomes publicly visible!
      final r3 = await svc.contribute(
        userId: 'user-b',
        message: scam,
        analysis: analysis,
        sourceType: 'text_scan',
        communityConsent: true,
      );
      expect(r3.visiblePublicly, isTrue);
      expect(r3.distinctUsers, equals(2));
      expect((await svc.listPublicClusters()).items.length, equals(1));
      expect((await svc.matchReadOnly(message: scam, analysis: analysis)).status, equals('matched'));

      // Deleting User B drops cluster back below threshold -> hidden again!
      await svc.deleteMyContributions(userId: 'user-b');
      expect((await svc.listPublicClusters()).items, isEmpty);
    });

    test('rate limiter enforces window quota and returns retry-after', () {
      var now = DateTime(2026, 1, 1, 0, 0, 0);
      final limiter = SlidingWindowRateLimiter(
        maxRequests: 2,
        windowSeconds: 60,
        clock: () => now,
      );
      expect(limiter.allow('ip:1').allowed, isTrue);
      expect(limiter.allow('ip:1').allowed, isTrue);
      final blocked = limiter.allow('ip:1');
      expect(blocked.allowed, isFalse);
      expect(blocked.retryAfterSeconds, greaterThan(0));

      now = now.add(const Duration(seconds: 61));
      expect(limiter.allow('ip:1').allowed, isTrue);
    });

    test('HMAC key rotation handles rotated, not_found, and collision safely', () async {
      final repo = _FakeCrowdShieldRepo();
      const settings = AppSettings(
        crowdShieldEnabled: true,
        supabaseUrl: 'https://example.supabase.co',
        supabaseServiceRoleKey: 'sb_secret_dummy_server_key',
        crowdShieldHmacSecret: testSecret,
        crowdShieldHmacKeyVersion: 1,
        crowdShieldReportCooldownSeconds: 0,
      );
      final svc = CrowdShieldService(settings, repo);
      const m1 = 'URGENT: Your SBI bank account will be blocked immediately! Update KYC now.';
      const m2 = 'Congratulations! Pay Rs 499 registration fee for your guaranteed job offer.';
      final c1 = await svc.contribute(
        userId: 'u1',
        message: m1,
        analysis: analyzer.analyze(const ScanRequest(message: m1, consent: true)),
        sourceType: 'text_scan',
        communityConsent: true,
      );
      final c2 = await svc.contribute(
        userId: 'u2',
        message: m2,
        analysis: analyzer.analyze(const ScanRequest(message: m2, consent: true)),
        sourceType: 'text_scan',
        communityConsent: true,
      );

      final rotatedFp = computeExactFingerprint(
        canonicalizeExactText(m1),
        secret: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        keyVersion: 2,
      );
      expect(
        await svc.safeRotateClusterKey(
          clusterId: c1.clusterId,
          newKeyVersion: 2,
          newExactFingerprint: rotatedFp,
        ),
        equals('rotated'),
      );
      expect(
        await svc.safeRotateClusterKey(
          clusterId: '00000000-0000-4000-8000-999999999999',
          newKeyVersion: 2,
          newExactFingerprint: rotatedFp,
        ),
        equals('not_found'),
      );
      // Rotating c2 onto c1's exact v2 digest MUST return 'collision', never overwrite c1.
      expect(
        await svc.safeRotateClusterKey(
          clusterId: c2.clusterId,
          newKeyVersion: 2,
          newExactFingerprint: rotatedFp,
        ),
        equals('collision'),
      );
    });

    test('similarity detects variant with swapped phone/UPI/amount while rejecting benign text', () {
      const a =
          'URGENT: Dear Ramesh Kumar, your bank account will be blocked immediately. Pay Rs 499 to scam1@upi or call +91 9876543210 to verify your KYC today.';
      const b =
          'URGENT: Dear Priya Nair, your bank account will be blocked immediately. Pay Rs 999 to scam2@upi or call +91 9123456789 to verify your KYC today.';
      const benign =
          'Hi team, let us meet tomorrow afternoon at the college library to review our software engineering slides and finalize the demo agenda.';

      final pA = buildOpaquePayload(
        a,
        tacticNames: const ['Urgency & Pressure', 'Fear & Threat'],
        riskLevel: 'HIGH',
        secret: testSecret,
        keyVersion: 1,
      );
      final pB = buildOpaquePayload(
        b,
        tacticNames: const ['Urgency & Pressure', 'Fear & Threat'],
        riskLevel: 'HIGH',
        secret: testSecret,
        keyVersion: 1,
      );
      final pBenign = buildOpaquePayload(
        benign,
        tacticNames: const [],
        riskLevel: 'LOW',
        secret: testSecret,
        keyVersion: 1,
      );

      final simVariant = scoreSimilarity(
        pB,
        candidateTemplateSignature: pA.templateSignature,
        candidateFeatureHashes: pA.featureHashes,
        candidateTactics: pA.tacticSignature,
      );
      expect(simVariant.matched, isTrue);
      expect(simVariant.templateHmacMatch, isTrue);

      final simBenign = scoreSimilarity(
        pBenign,
        candidateTemplateSignature: pA.templateSignature,
        candidateFeatureHashes: pA.featureHashes,
        candidateTactics: pA.tacticSignature,
      );
      expect(simBenign.matched, isFalse);
    });

    test('cooldown prevents rapid duplicate report inflation by the same user', () async {
      final repo = _FakeCrowdShieldRepo();
      const settings = AppSettings(
        crowdShieldEnabled: true,
        supabaseUrl: 'https://example.supabase.co',
        supabaseServiceRoleKey: 'sb_secret_dummy_server_key',
        crowdShieldHmacSecret: testSecret,
        crowdShieldReportCooldownSeconds: 3600,
      );
      final svc = CrowdShieldService(settings, repo);
      const scam =
          'URGENT: Pay Rs 499 registration fee to unlock your guaranteed work from home job offer immediately!';
      final analysis = analyzer.analyze(const ScanRequest(message: scam, consent: true));

      final first = await svc.contribute(
        userId: 'user-spammer',
        message: scam,
        analysis: analysis,
        sourceType: 'text_scan',
        communityConsent: true,
      );
      expect(first.reportRecorded, isTrue);
      expect(first.totalReports, equals(1));

      final second = await svc.contribute(
        userId: 'user-spammer',
        message: scam,
        analysis: analysis,
        sourceType: 'text_scan',
        communityConsent: true,
      );
      expect(second.reportRecorded, isFalse);
      expect(second.totalReports, equals(1));
      expect(second.note.toLowerCase(), contains('cooldown'));
    });

    test('feedback submission deduplicates per user per cluster', () async {
      final repo = _FakeCrowdShieldRepo();
      const settings = AppSettings(
        crowdShieldEnabled: true,
        supabaseUrl: 'https://example.supabase.co',
        supabaseServiceRoleKey: 'sb_secret_dummy_server_key',
        crowdShieldHmacSecret: testSecret,
      );
      final svc = CrowdShieldService(settings, repo);
      await svc.submitFeedback(
        userId: 'u1',
        clusterId: '00000000-0000-4000-8000-000000000001',
        warningHelpful: true,
      );
      final updated = await svc.submitFeedback(
        userId: 'u1',
        clusterId: '00000000-0000-4000-8000-000000000001',
        warningHelpful: false,
        helpedRecognizeScam: true,
      );
      expect(updated.warningHelpful, isFalse);
      expect(updated.helpedRecognizeScam, isTrue);
      expect(repo.feedback.length, equals(1));
    });
  });
}
