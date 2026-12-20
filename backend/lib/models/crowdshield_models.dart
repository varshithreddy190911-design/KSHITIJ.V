const Set<String> allowedScamCategories = {
  'job_scam',
  'bank_kyc',
  'impersonation',
  'credential_theft',
  'advance_fee',
  'payment_fraud',
  'authority_scam',
  'reward_lure',
  'malware_install',
  'malicious_link',
  'social_engineering',
  'urgency',
  'scarcity',
  'emotional_manipulation',
  'social_proof',
  'threat',
  'secrecy',
  'general',
};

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

  static ImpactMetric fromJson(Map<String, dynamic>? json) {
    if (json == null) return const ImpactMetric();
    return ImpactMetric(
      yesCount: (json['yes_count'] as num?)?.toInt(),
      noCount: (json['no_count'] as num?)?.toInt(),
      answeredCount: (json['answered_count'] as num?)?.toInt(),
      percentage: (json['percentage'] as num?)?.toDouble(),
      suppressed: json['suppressed'] != false,
    );
  }

  Map<String, Object?> toJson() => {
        'yes_count': yesCount,
        'no_count': noCount,
        'answered_count': answeredCount,
        'percentage': percentage,
        'suppressed': suppressed,
      };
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

  static CrowdShieldImpactStats fromJson(Map<String, dynamic>? json) {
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

  Map<String, Object?> toJson() => {
        'warning_helpful': warningHelpful.toJson(),
        'helped_recognize_scam': helpedRecognizeScam.toJson(),
        'avoided_suspicious_action': avoidedSuspiciousAction.toJson(),
      };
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
    this.firstSeenAt,
    this.lastSeenAt,
    this.impact,
    this.note,
  });

  final String status; // matched | no_match | unavailable
  final String? matchType; // exact | similar
  final double? similarityScore;
  final String? clusterId;
  final String? scamCategory;
  final String? riskLevel;
  final List<String> tacticNames;
  final int? totalReports;
  final int? distinctUsers;
  final DateTime? firstSeenAt;
  final DateTime? lastSeenAt;
  final CrowdShieldImpactStats? impact;
  final String? note;

  Map<String, Object?> toJson() => {
        'status': status,
        'match_type': matchType,
        'similarity_score': similarityScore,
        'cluster_id': clusterId,
        'scam_category': scamCategory,
        'risk_level': riskLevel,
        'tactic_names': tacticNames,
        'total_reports': totalReports,
        'distinct_users': distinctUsers,
        'first_seen_at': firstSeenAt?.toUtc().toIso8601String(),
        'last_seen_at': lastSeenAt?.toUtc().toIso8601String(),
        'impact': impact?.toJson(),
        'note': note,
      };
}

class CrowdShieldContributionResult {
  const CrowdShieldContributionResult({
    required this.clusterId,
    required this.matchType,
    required this.reportRecorded,
    required this.isNewDistinctUser,
    required this.sourceType,
    required this.scamCategory,
    required this.riskLevel,
    required this.tacticNames,
    required this.totalReports,
    required this.distinctUsers,
    required this.firstSeenAt,
    required this.lastSeenAt,
    required this.visiblePublicly,
    required this.note,
  });

  final String clusterId;
  final String matchType; // new | exact | similar
  final bool reportRecorded;
  final bool isNewDistinctUser;
  final String sourceType; // text_scan | screenshot_ocr
  final String scamCategory;
  final String riskLevel;
  final List<String> tacticNames;
  final int totalReports;
  final int distinctUsers;
  final DateTime firstSeenAt;
  final DateTime lastSeenAt;
  final bool visiblePublicly;
  final String note;

  Map<String, Object?> toJson() => {
        'cluster_id': clusterId,
        'match_type': matchType,
        'report_recorded': reportRecorded,
        'is_new_distinct_user': isNewDistinctUser,
        'source_type': sourceType,
        'scam_category': scamCategory,
        'risk_level': riskLevel,
        'tactic_names': tacticNames,
        'total_reports': totalReports,
        'distinct_users': distinctUsers,
        'first_seen_at': firstSeenAt.toUtc().toIso8601String(),
        'last_seen_at': lastSeenAt.toUtc().toIso8601String(),
        'visible_publicly': visiblePublicly,
        'note': note,
      };
}

class CrowdShieldFeedbackResponse {
  const CrowdShieldFeedbackResponse({
    required this.clusterId,
    this.warningHelpful,
    this.helpedRecognizeScam,
    this.avoidedSuspiciousAction,
    required this.updatedAt,
  });

  final String clusterId;
  final bool? warningHelpful;
  final bool? helpedRecognizeScam;
  final bool? avoidedSuspiciousAction;
  final DateTime updatedAt;

  Map<String, Object?> toJson() => {
        'cluster_id': clusterId,
        'warning_helpful': warningHelpful,
        'helped_recognize_scam': helpedRecognizeScam,
        'avoided_suspicious_action': avoidedSuspiciousAction,
        'updated_at': updatedAt.toUtc().toIso8601String(),
      };
}

class CategoryStat {
  const CategoryStat({
    required this.category,
    required this.patternCount,
    required this.reportCount,
  });

  final String category;
  final int patternCount;
  final int reportCount;

  static CategoryStat fromJson(Map<String, dynamic> json) => CategoryStat(
        category: json['category']?.toString() ?? 'general',
        patternCount: (json['pattern_count'] as num?)?.toInt() ?? 0,
        reportCount: (json['report_count'] as num?)?.toInt() ?? 0,
      );

  Map<String, Object?> toJson() => {
        'category': category,
        'pattern_count': patternCount,
        'report_count': reportCount,
      };
}

class TacticStat {
  const TacticStat({
    required this.tactic,
    required this.patternCount,
  });

  final String tactic;
  final int patternCount;

  static TacticStat fromJson(Map<String, dynamic> json) => TacticStat(
        tactic: json['tactic']?.toString() ?? 'Unknown',
        patternCount: (json['pattern_count'] as num?)?.toInt() ?? 0,
      );

  Map<String, Object?> toJson() => {
        'tactic': tactic,
        'pattern_count': patternCount,
      };
}

class CrowdShieldStatsResponse {
  const CrowdShieldStatsResponse({
    required this.minDistinctUsersThreshold,
    required this.activePatterns,
    required this.totalReports,
    required this.distinctContributors,
    required this.topCategories,
    required this.topTactics,
    required this.impact,
  });

  final int minDistinctUsersThreshold;
  final int activePatterns;
  final int totalReports;
  final int distinctContributors;
  final List<CategoryStat> topCategories;
  final List<TacticStat> topTactics;
  final CrowdShieldImpactStats impact;

  static CrowdShieldStatsResponse fromJson(Map<String, dynamic> json) {
    final cats = (json['top_categories'] as List<dynamic>? ?? [])
        .whereType<Map<String, dynamic>>()
        .map(CategoryStat.fromJson)
        .toList();
    final tacs = (json['top_tactics'] as List<dynamic>? ?? [])
        .whereType<Map<String, dynamic>>()
        .map(TacticStat.fromJson)
        .toList();
    return CrowdShieldStatsResponse(
      minDistinctUsersThreshold:
          ((json['min_distinct_users_threshold'] as num?)?.toInt() ?? 2)
              .clamp(2, 1000),
      activePatterns: (json['active_patterns'] as num?)?.toInt() ?? 0,
      totalReports: (json['total_reports'] as num?)?.toInt() ?? 0,
      distinctContributors:
          (json['distinct_contributors'] as num?)?.toInt() ?? 0,
      topCategories: cats,
      topTactics: tacs,
      impact: CrowdShieldImpactStats.fromJson(
        json['impact'] as Map<String, dynamic>?,
      ),
    );
  }

  Map<String, Object?> toJson() => {
        'min_distinct_users_threshold': minDistinctUsersThreshold,
        'active_patterns': activePatterns,
        'total_reports': totalReports,
        'distinct_contributors': distinctContributors,
        'top_categories': topCategories.map((c) => c.toJson()).toList(),
        'top_tactics': topTactics.map((t) => t.toJson()).toList(),
        'impact': impact.toJson(),
      };
}

class CrowdShieldClusterSummary {
  const CrowdShieldClusterSummary({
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

  Map<String, Object?> toJson() => {
        'cluster_id': clusterId,
        'scam_category': scamCategory,
        'risk_level': riskLevel,
        'tactic_names': tacticNames,
        'total_reports': totalReports,
        'distinct_users': distinctUsers,
        'first_seen_at': firstSeenAt.toUtc().toIso8601String(),
        'last_seen_at': lastSeenAt.toUtc().toIso8601String(),
        'impact': impact.toJson(),
      };
}

class CrowdShieldClusterListResponse {
  const CrowdShieldClusterListResponse({
    required this.minDistinctUsersThreshold,
    required this.limit,
    required this.offset,
    required this.items,
  });

  final int minDistinctUsersThreshold;
  final int limit;
  final int offset;
  final List<CrowdShieldClusterSummary> items;

  Map<String, Object?> toJson() => {
        'min_distinct_users_threshold': minDistinctUsersThreshold,
        'limit': limit,
        'offset': offset,
        'items': items.map((i) => i.toJson()).toList(),
      };
}

class CrowdShieldDeleteContributionsResponse {
  const CrowdShieldDeleteContributionsResponse({
    required this.reportsDeleted,
    required this.feedbackDeleted,
    required this.clustersAffected,
    required this.clustersRemoved,
  });

  final int reportsDeleted;
  final int feedbackDeleted;
  final int clustersAffected;
  final int clustersRemoved;

  static CrowdShieldDeleteContributionsResponse fromJson(
    Map<String, dynamic> json,
  ) =>
      CrowdShieldDeleteContributionsResponse(
        reportsDeleted: (json['reports_deleted'] as num?)?.toInt() ?? 0,
        feedbackDeleted: (json['feedback_deleted'] as num?)?.toInt() ?? 0,
        clustersAffected: (json['clusters_affected'] as num?)?.toInt() ?? 0,
        clustersRemoved: (json['clusters_removed'] as num?)?.toInt() ?? 0,
      );

  Map<String, Object?> toJson() => {
        'reports_deleted': reportsDeleted,
        'feedback_deleted': feedbackDeleted,
        'clusters_affected': clustersAffected,
        'clusters_removed': clustersRemoved,
      };
}
