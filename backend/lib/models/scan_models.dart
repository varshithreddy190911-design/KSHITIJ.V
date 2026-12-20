import 'package:kshitij_v_backend/models/crowdshield_models.dart';

const int defaultMaxMessageLength = 10000;

const Set<String> allowedMessageTypes = {
  'auto',
  'sms',
  'whatsapp',
  'email',
  'job_offer',
  'payment_request',
  'bank_kyc',
  'other',
};

const String defaultScanDisclaimer =
    'This heuristic score is not a statistically calibrated probability and '
    'cannot guarantee that any message is safe. Always verify through official channels.';

class ScanRequest {
  const ScanRequest({
    required this.message,
    this.language = 'en',
    this.messageType = 'auto',
    required this.consent,
  });

  final String message;
  final String language;
  final String messageType;
  final bool consent;

  static ScanRequest fromJson(
    Map<String, dynamic> json, {
    int maxLength = defaultMaxMessageLength,
  }) {
    final rawConsent = json['consent'];
    if (rawConsent != true) {
      throw const FormatException(
        'Explicit user consent is required before analyzing a message.',
      );
    }

    final rawMsg = json['message'];
    if (rawMsg is! String) {
      throw const FormatException('Message must be a text string.');
    }
    final cleaned = rawMsg.replaceAll('\x00', '').trim();
    if (cleaned.isEmpty) {
      throw const FormatException(
        'Message cannot be empty or contain only whitespace.',
      );
    }
    if (cleaned.length > maxLength) {
      throw FormatException(
        'Message exceeds the maximum allowed length of $maxLength characters.',
      );
    }

    final rawLang = json['language'];
    var language = 'en';
    if (rawLang is String) {
      final norm = rawLang.trim().toLowerCase();
      if (norm.isNotEmpty) {
        language = norm.length > 16 ? norm.substring(0, 16) : norm;
      }
    }

    final rawType = json['message_type'];
    final messageType = (rawType is String && allowedMessageTypes.contains(rawType))
        ? rawType
        : 'auto';

    return ScanRequest(
      message: cleaned,
      language: language,
      messageType: messageType,
      consent: true,
    );
  }
}

class DetectedTactic {
  const DetectedTactic({
    required this.name,
    required this.severity,
    required this.explanation,
    required this.evidence,
  });

  final String name;
  final String severity; // LOW, MEDIUM, HIGH
  final String explanation;
  final List<String> evidence;

  Map<String, Object?> toJson() => {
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

  Map<String, Object?> toJson() => {
        'text': text,
        'reason': reason,
        'category': category,
        'start_index': startIndex,
        'end_index': endIndex,
      };
}

class ScanResponse {
  const ScanResponse({
    required this.analysisMode,
    required this.provider,
    required this.riskScore,
    required this.riskLevel,
    required this.riskLabel,
    required this.summary,
    required this.detectedTactics,
    required this.evidence,
    required this.suspiciousIndicators,
    required this.missingVerification,
    required this.recommendedActions,
    required this.confidence,
    required this.limitations,
    this.promptInjectionDetected = false,
    this.disclaimer = defaultScanDisclaimer,
    this.analyzedAt,
    this.crowdShield,
  });

  final String analysisMode; // mock | ai
  final String provider;
  final int riskScore;
  final String riskLevel; // LOW | MEDIUM | HIGH | CRITICAL | INCONCLUSIVE
  final String riskLabel;
  final String summary;
  final List<DetectedTactic> detectedTactics;
  final List<EvidenceItem> evidence;
  final List<String> suspiciousIndicators;
  final List<String> missingVerification;
  final List<String> recommendedActions;
  final String confidence; // LOW | MEDIUM | HIGH
  final List<String> limitations;
  final bool promptInjectionDetected;
  final String disclaimer;
  final String? analyzedAt;
  final CrowdShieldScanMatch? crowdShield;

  ScanResponse copyWith({CrowdShieldScanMatch? crowdShield}) {
    return ScanResponse(
      analysisMode: analysisMode,
      provider: provider,
      riskScore: riskScore,
      riskLevel: riskLevel,
      riskLabel: riskLabel,
      summary: summary,
      detectedTactics: detectedTactics,
      evidence: evidence,
      suspiciousIndicators: suspiciousIndicators,
      missingVerification: missingVerification,
      recommendedActions: recommendedActions,
      confidence: confidence,
      limitations: limitations,
      promptInjectionDetected: promptInjectionDetected,
      disclaimer: disclaimer,
      analyzedAt: analyzedAt,
      crowdShield: crowdShield ?? this.crowdShield,
    );
  }

  Map<String, Object?> toJson() => {
        'analysis_mode': analysisMode,
        'provider': provider,
        'risk_score': riskScore,
        'risk_level': riskLevel,
        'risk_label': riskLabel,
        'summary': summary,
        'detected_tactics': detectedTactics.map((t) => t.toJson()).toList(),
        'evidence': evidence.map((e) => e.toJson()).toList(),
        'suspicious_indicators': suspiciousIndicators,
        'missing_verification': missingVerification,
        'recommended_actions': recommendedActions,
        'confidence': confidence,
        'limitations': limitations,
        'prompt_injection_detected': promptInjectionDetected,
        'disclaimer': disclaimer,
        'analyzed_at': analyzedAt ?? DateTime.now().toUtc().toIso8601String(),
        'crowdshield': crowdShield?.toJson(),
      };
}
