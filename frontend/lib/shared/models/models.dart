/// Unified domain models for KSHITIJ.V Flutter frontend.
library;

class DetectedTactic {
  const DetectedTactic({
    required this.name,
    required this.severity,
    required this.explanation,
    required this.evidence,
  });

  final String name;
  final String severity;
  final String explanation;
  final List<String> evidence;

  factory DetectedTactic.fromJson(Map<String, dynamic> json) => DetectedTactic(
        name: json['name']?.toString() ?? 'Unknown',
        severity: json['severity']?.toString() ?? 'LOW',
        explanation: json['explanation']?.toString() ?? '',
        evidence: (json['evidence'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList(),
      );

  Map<String, dynamic> toJson() => {
        'name': name,
        'severity': severity,
        'explanation': explanation,
        'evidence': evidence,
      };
}

class EvidenceItem {
  const EvidenceItem({
    required this.text,
    required this.reason,
    required this.category,
    this.startIndex,
    this.endIndex,
  });

  final String text;
  final String reason;
  final String category;
  final int? startIndex;
  final int? endIndex;

  factory EvidenceItem.fromJson(Map<String, dynamic> json) => EvidenceItem(
        text: json['text']?.toString() ?? '',
        reason: json['reason']?.toString() ?? '',
        category: json['category']?.toString() ?? 'general',
        startIndex: (json['start_index'] as num?)?.toInt(),
        endIndex: (json['end_index'] as num?)?.toInt(),
      );

  Map<String, dynamic> toJson() => {
        'text': text,
        'reason': reason,
        'category': category,
        'start_index': startIndex,
        'end_index': endIndex,
      };
}

class ImpactMetric {
  const ImpactMetric({
    this.yesCount,
    this.noCount,
    this.answeredCount,
    this.percentage,
    this.suppressed = true,
  });

  final int? yesCount;
  final int? noCount;
  final int? answeredCount;
  final double? percentage;
  final bool suppressed;

  factory ImpactMetric.fromJson(Map<String, dynamic>? json) {
    if (json == null) return const ImpactMetric();
    return ImpactMetric(
      yesCount: (json['yes_count'] as num?)?.toInt(),
      noCount: (json['no_count'] as num?)?.toInt(),
      answeredCount: (json['answered_count'] as num?)?.toInt(),
      percentage: (json['percentage'] as num?)?.toDouble(),
      suppressed: json['suppressed'] != false,
    );
  }
}

class CrowdShieldImpactStats {
  const CrowdShieldImpactStats({
    this.warningHelpful = const ImpactMetric(),
    this.helpedRecognizeScam = const ImpactMetric(),
    this.avoidedSuspiciousAction = const ImpactMetric(),
  });

  final ImpactMetric warningHelpful;
  final ImpactMetric helpedRecognizeScam;
  final ImpactMetric avoidedSuspiciousAction;

  factory CrowdShieldImpactStats.fromJson(Map<String, dynamic>? json) {
    if (json == null) return const CrowdShieldImpactStats();
    return CrowdShieldImpactStats(
      warningHelpful: ImpactMetric.fromJson(
        json['warning_helpful'] as Map<String, dynamic>?,
      ),
      helpedRecognizeScam: ImpactMetric.fromJson(
        json['helped_recognize_scam'] as Map<String, dynamic>?,
      ),
      avoidedSuspiciousAction: ImpactMetric.fromJson(
        json['avoided_suspicious_action'] as Map<String, dynamic>?,
      ),
    );
  }
}

class CrowdShieldScanMatch {
  const CrowdShieldScanMatch({
    required this.status,
    this.matchType,
    this.similarityScore,
    this.clusterId,
    this.scamCategory,
    this.riskLevel,
    this.tacticNames = const [],
    this.totalReports,
    this.distinctUsers,
    this.note,
  });

  final String status;
  final String? matchType;
  final double? similarityScore;
  final String? clusterId;
  final String? scamCategory;
  final String? riskLevel;
  final List<String> tacticNames;
  final int? totalReports;
  final int? distinctUsers;
  final String? note;

  factory CrowdShieldScanMatch.fromJson(Map<String, dynamic> json) =>
      CrowdShieldScanMatch(
        status: json['status']?.toString() ?? 'unavailable',
        matchType: json['match_type']?.toString(),
        similarityScore: (json['similarity_score'] as num?)?.toDouble(),
        clusterId: json['cluster_id']?.toString(),
        scamCategory: json['scam_category']?.toString(),
        riskLevel: json['risk_level']?.toString(),
        tacticNames: (json['tactic_names'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList(),
        totalReports: (json['total_reports'] as num?)?.toInt(),
        distinctUsers: (json['distinct_users'] as num?)?.toInt(),
        note: json['note']?.toString(),
      );
}

class ScanResult {
  const ScanResult({
    required this.scanType, // message | url | screenshot
    required this.analysisMode, // mock | offline_local | heuristic_only | hybrid
    required this.provider,
    required this.riskScore,
    required this.riskLevel,
    required this.riskLabel,
    required this.summary,
    this.detectedTactics = const [],
    this.evidence = const [],
    this.suspiciousIndicators = const [],
    this.missingVerification = const [],
    this.recommendedActions = const [],
    this.limitations = const [],
    this.confidence = 'LOW',
    this.promptInjectionDetected = false,
    this.disclaimer =
        'This heuristic risk assessment is NOT a probability and cannot guarantee safety. '
            'Always verify independently through official channels.',
    required this.analyzedAt,
    this.isOffline = false,
    this.originalSnippet,
    this.defangedUrl,
    this.crowdShieldMatch,
    this.ocrText,
  });

  final String scanType;
  final String analysisMode;
  final String provider;
  final int riskScore;
  final String riskLevel;
  final String riskLabel;
  final String summary;
  final List<DetectedTactic> detectedTactics;
  final List<EvidenceItem> evidence;
  final List<String> suspiciousIndicators;
  final List<String> missingVerification;
  final List<String> recommendedActions;
  final List<String> limitations;
  final String confidence;
  final bool promptInjectionDetected;
  final String disclaimer;
  final DateTime analyzedAt;
  final bool isOffline;
  final String? originalSnippet; // Used strictly in memory for highlighting; never persisted in CrowdShield
  final String? defangedUrl;
  final CrowdShieldScanMatch? crowdShieldMatch;
  final String? ocrText;

  factory ScanResult.fromMessageJson(
    Map<String, dynamic> json, {
    String? originalText,
    String scanType = 'message',
  }) {
    return ScanResult(
      scanType: scanType,
      analysisMode: json['analysis_mode']?.toString() ?? 'mock',
      provider: json['provider']?.toString() ?? 'mock_rule_engine',
      riskScore: (json['risk_score'] as num?)?.toInt() ?? 0,
      riskLevel: json['risk_level']?.toString() ?? 'INCONCLUSIVE',
      riskLabel: json['risk_label']?.toString() ?? 'Unknown',
      summary: json['summary']?.toString() ?? '',
      detectedTactics: (json['detected_tactics'] as List<dynamic>? ?? [])
          .whereType<Map<String, dynamic>>()
          .map(DetectedTactic.fromJson)
          .toList(),
      evidence: (json['evidence'] as List<dynamic>? ?? [])
          .whereType<Map<String, dynamic>>()
          .map(EvidenceItem.fromJson)
          .toList(),
      suspiciousIndicators:
          (json['suspicious_indicators'] as List<dynamic>? ?? [])
              .map((e) => e.toString())
              .toList(),
      missingVerification:
          (json['missing_verification'] as List<dynamic>? ?? [])
              .map((e) => e.toString())
              .toList(),
      recommendedActions:
          (json['recommended_actions'] as List<dynamic>? ?? [])
              .map((e) => e.toString())
              .toList(),
      limitations: (json['limitations'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      confidence: json['confidence']?.toString() ?? 'LOW',
      promptInjectionDetected: json['prompt_injection_detected'] == true,
      disclaimer: json['disclaimer']?.toString() ??
          'Heuristic assessment only — never guarantees safety.',
      analyzedAt: DateTime.tryParse(json['analyzed_at']?.toString() ?? '') ??
          DateTime.now().toUtc(),
      isOffline: false,
      originalSnippet: originalText,
      crowdShieldMatch: json['crowdshield'] is Map<String, dynamic>
          ? CrowdShieldScanMatch.fromJson(
              json['crowdshield'] as Map<String, dynamic>,
            )
          : null,
    );
  }

  factory ScanResult.fromUrlJson(Map<String, dynamic> json) {
    final indicators = (json['indicators'] as List<dynamic>? ?? [])
        .whereType<Map<String, dynamic>>()
        .toList();
    return ScanResult(
      scanType: 'url',
      analysisMode: json['analysis_mode']?.toString() ?? 'heuristic_only',
      provider: 'zero_fetch_url_engine',
      riskScore: (json['risk_score'] as num?)?.toInt() ?? 0,
      riskLevel: json['risk_level']?.toString() ?? 'LOW',
      riskLabel: json['risk_label']?.toString() ?? 'Unknown',
      summary: json['summary']?.toString() ?? '',
      suspiciousIndicators:
          indicators.map((i) => i['title']?.toString() ?? '').where((s) => s.isNotEmpty).toList(),
      evidence: indicators
          .map(
            (i) => EvidenceItem(
              text: i['evidence']?.toString() ?? '',
              reason: i['explanation']?.toString() ?? '',
              category: i['category']?.toString() ?? 'url',
            ),
          )
          .toList(),
      recommendedActions:
          (json['recommended_actions'] as List<dynamic>? ?? [])
              .map((e) => e.toString())
              .toList(),
      limitations: (json['limitations'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      disclaimer: json['disclaimer']?.toString() ??
          'Zero-fetch heuristic inspection never guarantees a URL is safe.',
      analyzedAt: DateTime.tryParse(json['analyzed_at']?.toString() ?? '') ??
          DateTime.now().toUtc(),
      defangedUrl: json['defanged_url']?.toString(),
    );
  }
}

class HealthStatus {
  const HealthStatus({
    required this.isOnline,
    this.apiStatus = 'offline',
    this.aiScanner = 'offline',
    this.database = 'offline',
    this.urlIntelligence = 'offline',
    this.screenshotOcr = 'offline',
    this.crowdShield = 'offline',
    this.version = '',
  });

  final bool isOnline;
  final String apiStatus;
  final String aiScanner;
  final String database;
  final String urlIntelligence;
  final String screenshotOcr;
  final String crowdShield;
  final String version;

  factory HealthStatus.fromJson(Map<String, dynamic> json) {
    final checks = json['checks'] as Map<String, dynamic>? ?? {};
    return HealthStatus(
      isOnline: json['status'] == 'ok',
      apiStatus: checks['api']?.toString() ?? 'ok',
      aiScanner: checks['ai_scanner']?.toString() ?? 'mock_mode',
      database: checks['database']?.toString() ?? 'not_configured',
      urlIntelligence: checks['url_intelligence']?.toString() ?? 'heuristic_only',
      screenshotOcr: checks['screenshot_ocr']?.toString() ?? 'not_configured',
      crowdShield: checks['crowdshield']?.toString() ?? 'not_configured',
      version: json['version']?.toString() ?? '1.0.0',
    );
  }
}

class CrowdShieldCategoryStat {
  const CrowdShieldCategoryStat({
    required this.category,
    required this.patternCount,
    required this.reportCount,
  });

  final String category;
  final int patternCount;
  final int reportCount;

  factory CrowdShieldCategoryStat.fromJson(Map<String, dynamic> json) =>
      CrowdShieldCategoryStat(
        category: json['category']?.toString() ?? 'general',
        patternCount: (json['pattern_count'] as num?)?.toInt() ?? 0,
        reportCount: (json['report_count'] as num?)?.toInt() ?? 0,
      );
}

class CrowdShieldTacticStat {
  const CrowdShieldTacticStat({
    required this.tactic,
    required this.patternCount,
  });

  final String tactic;
  final int patternCount;

  factory CrowdShieldTacticStat.fromJson(Map<String, dynamic> json) =>
      CrowdShieldTacticStat(
        tactic: json['tactic']?.toString() ?? 'Unknown',
        patternCount: (json['pattern_count'] as num?)?.toInt() ?? 0,
      );
}

class CrowdShieldStats {
  const CrowdShieldStats({
    this.minDistinctUsersThreshold = 2,
    this.activePatterns = 0,
    this.totalReports = 0,
    this.distinctContributors = 0,
    this.topCategories = const [],
    this.topTactics = const [],
    this.impact = const CrowdShieldImpactStats(),
  });

  final int minDistinctUsersThreshold;
  final int activePatterns;
  final int totalReports;
  final int distinctContributors;
  final List<CrowdShieldCategoryStat> topCategories;
  final List<CrowdShieldTacticStat> topTactics;
  final CrowdShieldImpactStats impact;

  factory CrowdShieldStats.fromJson(Map<String, dynamic> json) =>
      CrowdShieldStats(
        minDistinctUsersThreshold:
            (json['min_distinct_users_threshold'] as num?)?.toInt() ?? 2,
        activePatterns: (json['active_patterns'] as num?)?.toInt() ?? 0,
        totalReports: (json['total_reports'] as num?)?.toInt() ?? 0,
        distinctContributors:
            (json['distinct_contributors'] as num?)?.toInt() ?? 0,
        topCategories: (json['top_categories'] as List<dynamic>? ?? [])
            .whereType<Map<String, dynamic>>()
            .map(CrowdShieldCategoryStat.fromJson)
            .toList(),
        topTactics: (json['top_tactics'] as List<dynamic>? ?? [])
            .whereType<Map<String, dynamic>>()
            .map(CrowdShieldTacticStat.fromJson)
            .toList(),
        impact: CrowdShieldImpactStats.fromJson(
          json['impact'] as Map<String, dynamic>?,
        ),
      );
}

class CrowdShieldCluster {
  const CrowdShieldCluster({
    required this.clusterId,
    required this.scamCategory,
    required this.riskLevel,
    required this.tacticNames,
    required this.totalReports,
    required this.distinctUsers,
    required this.firstSeenAt,
    required this.lastSeenAt,
    required this.impact,
  });

  final String clusterId;
  final String scamCategory;
  final String riskLevel;
  final List<String> tacticNames;
  final int totalReports;
  final int distinctUsers;
  final DateTime firstSeenAt;
  final DateTime lastSeenAt;
  final CrowdShieldImpactStats impact;

  factory CrowdShieldCluster.fromJson(Map<String, dynamic> json) =>
      CrowdShieldCluster(
        clusterId: json['cluster_id']?.toString() ?? '',
        scamCategory: json['scam_category']?.toString() ?? 'general',
        riskLevel: json['risk_level']?.toString() ?? 'MEDIUM',
        tacticNames: (json['tactic_names'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList(),
        totalReports: (json['total_reports'] as num?)?.toInt() ?? 0,
        distinctUsers: (json['distinct_users'] as num?)?.toInt() ?? 0,
        firstSeenAt: DateTime.tryParse(json['first_seen_at']?.toString() ?? '') ??
            DateTime.now().toUtc(),
        lastSeenAt: DateTime.tryParse(json['last_seen_at']?.toString() ?? '') ??
            DateTime.now().toUtc(),
        impact: CrowdShieldImpactStats.fromJson(
          json['impact'] as Map<String, dynamic>?,
        ),
      );
}

class ScanHistoryItem {
  const ScanHistoryItem({
    required this.id,
    required this.scanType,
    required this.riskScore,
    required this.riskLevel,
    required this.riskLabel,
    required this.summary,
    required this.indicators,
    required this.tactics,
    required this.recommendedActions,
    required this.isOffline,
    required this.createdAt,
  });

  final String id;
  final String scanType;
  final int riskScore;
  final String riskLevel;
  final String riskLabel;
  final String summary;
  final List<String> indicators;
  final List<DetectedTactic> tactics;
  final List<String> recommendedActions;
  final bool isOffline;
  final DateTime createdAt;

  Map<String, dynamic> toJson() => {
        'id': id,
        'scan_type': scanType,
        'risk_score': riskScore,
        'risk_level': riskLevel,
        'risk_label': riskLabel,
        'summary': summary,
        'indicators': indicators,
        'tactics': tactics.map((t) => t.toJson()).toList(),
        'recommended_actions': recommendedActions,
        'is_offline': isOffline,
        'created_at': createdAt.toUtc().toIso8601String(),
      };

  factory ScanHistoryItem.fromJson(Map<String, dynamic> json) =>
      ScanHistoryItem(
        id: json['id']?.toString() ?? '',
        scanType: json['scan_type']?.toString() ?? 'message',
        riskScore: (json['risk_score'] as num?)?.toInt() ?? 0,
        riskLevel: json['risk_level']?.toString() ?? 'LOW',
        riskLabel: json['risk_label']?.toString() ?? 'Unknown',
        summary: json['summary']?.toString() ?? '',
        indicators: (json['indicators'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList(),
        tactics: (json['tactics'] as List<dynamic>? ?? [])
            .whereType<Map<String, dynamic>>()
            .map(DetectedTactic.fromJson)
            .toList(),
        recommendedActions:
            (json['recommended_actions'] as List<dynamic>? ?? [])
                .map((e) => e.toString())
                .toList(),
        isOffline: json['is_offline'] == true,
        createdAt: DateTime.tryParse(json['created_at']?.toString() ?? '') ??
            DateTime.now().toUtc(),
      );

  ScanResult toScanResult() => ScanResult(
        scanType: scanType,
        analysisMode: isOffline ? 'offline_local' : 'saved_metadata',
        provider: 'kshitij_v_history',
        riskScore: riskScore,
        riskLevel: riskLevel,
        riskLabel: riskLabel,
        summary: summary,
        detectedTactics: tactics,
        suspiciousIndicators: indicators,
        recommendedActions: recommendedActions,
        limitations: const [
          'Only minimal scan metadata is retained — raw messages and screenshots are never stored.',
        ],
        analyzedAt: createdAt,
        isOffline: isOffline,
      );
}
