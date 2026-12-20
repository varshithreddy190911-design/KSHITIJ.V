const int defaultMaxUrlLength = 2048;

const String defaultUrlDisclaimer =
    'This heuristic score is not a statistically calibrated probability. '
    'No threats detected does NOT guarantee a URL is safe. Never click untrusted links.';

class UrlCheckRequest {
  const UrlCheckRequest({
    required this.url,
    required this.consent,
    this.externalLookupConsent = false,
  });

  final String url;
  final bool consent;
  final bool externalLookupConsent;

  static UrlCheckRequest fromJson(
    Map<String, dynamic> json, {
    int maxLength = defaultMaxUrlLength,
  }) {
    if (json['consent'] != true) {
      throw const FormatException(
        'Explicit consent is required before analyzing a URL.',
      );
    }

    final rawUrl = json['url'];
    if (rawUrl is! String) {
      throw const FormatException('URL must be a text string.');
    }
    for (final code in rawUrl.codeUnits) {
      if (code < 32 || code == 127) {
        throw const FormatException(
          'URL must not contain control characters, newlines, or null bytes.',
        );
      }
    }
    final cleaned = rawUrl.trim();
    if (cleaned.isEmpty) {
      throw const FormatException('URL cannot be empty.');
    }
    if (cleaned.length > maxLength) {
      throw FormatException(
        'URL exceeds the maximum allowed length of $maxLength characters.',
      );
    }

    return UrlCheckRequest(
      url: cleaned,
      consent: true,
      externalLookupConsent: json['external_lookup_consent'] == true,
    );
  }
}

class UrlComponents {
  const UrlComponents({
    required this.scheme,
    required this.hostname,
    this.port,
    required this.path,
    this.queryParamCount = 0,
    this.hasFragment = false,
    this.hasUserinfo = false,
    this.isHttps = false,
    this.isIpLiteral = false,
    this.isPrivateOrReservedIp = false,
    this.isPunycode = false,
    this.hasNonAsciiHost = false,
    this.subdomainDepth = 0,
    this.isShortener = false,
    this.urlLength = 0,
  });

  final String scheme;
  final String hostname;
  final int? port;
  final String path;
  final int queryParamCount;
  final bool hasFragment;
  final bool hasUserinfo;
  final bool isHttps;
  final bool isIpLiteral;
  final bool isPrivateOrReservedIp;
  final bool isPunycode;
  final bool hasNonAsciiHost;
  final int subdomainDepth;
  final bool isShortener;
  final int urlLength;

  Map<String, Object?> toJson() => {
        'scheme': scheme,
        'hostname': hostname,
        'port': port,
        'path': path,
        'query_param_count': queryParamCount,
        'has_fragment': hasFragment,
        'has_userinfo': hasUserinfo,
        'is_https': isHttps,
        'is_ip_literal': isIpLiteral,
        'is_private_or_reserved_ip': isPrivateOrReservedIp,
        'is_punycode': isPunycode,
        'has_non_ascii_host': hasNonAsciiHost,
        'subdomain_depth': subdomainDepth,
        'is_shortener': isShortener,
        'url_length': urlLength,
      };
}

class UrlIndicator {
  const UrlIndicator({
    required this.id,
    required this.title,
    required this.severity,
    required this.category,
    required this.evidence,
    required this.explanation,
  });

  final String id;
  final String title;
  final String severity;
  final String category;
  final String evidence;
  final String explanation;

  Map<String, Object?> toJson() => {
        'id': id,
        'title': title,
        'severity': severity,
        'category': category,
        'evidence': evidence,
        'explanation': explanation,
      };
}

class ThreatIntelProviderResult {
  const ThreatIntelProviderResult({
    required this.provider,
    required this.displayName,
    required this.status,
    required this.summary,
    this.details = const [],
  });

  final String provider;
  final String displayName;
  final String status;
  final String summary;
  final List<String> details;

  Map<String, Object?> toJson() => {
        'provider': provider,
        'display_name': displayName,
        'status': status,
        'summary': summary,
        'details': details,
      };
}

class UrlCheckResponse {
  const UrlCheckResponse({
    required this.submittedUrl,
    required this.defangedUrl,
    required this.analysisMode,
    required this.riskScore,
    required this.riskLevel,
    required this.riskLabel,
    required this.summary,
    required this.components,
    required this.indicators,
    required this.threatIntelligence,
    required this.recommendedActions,
    required this.limitations,
    this.disclaimer = defaultUrlDisclaimer,
    this.analyzedAt,
  });

  final String submittedUrl;
  final String defangedUrl;
  final String analysisMode;
  final int riskScore;
  final String riskLevel;
  final String riskLabel;
  final String summary;
  final UrlComponents components;
  final List<UrlIndicator> indicators;
  final List<ThreatIntelProviderResult> threatIntelligence;
  final List<String> recommendedActions;
  final List<String> limitations;
  final String disclaimer;
  final String? analyzedAt;

  Map<String, Object?> toJson() => {
        'submitted_url': submittedUrl,
        'defanged_url': defangedUrl,
        'analysis_mode': analysisMode,
        'risk_score': riskScore,
        'risk_level': riskLevel,
        'risk_label': riskLabel,
        'summary': summary,
        'components': components.toJson(),
        'indicators': indicators.map((i) => i.toJson()).toList(),
        'threat_intelligence':
            threatIntelligence.map((t) => t.toJson()).toList(),
        'recommended_actions': recommendedActions,
        'limitations': limitations,
        'disclaimer': disclaimer,
        'analyzed_at': analyzedAt ?? DateTime.now().toUtc().toIso8601String(),
      };
}
