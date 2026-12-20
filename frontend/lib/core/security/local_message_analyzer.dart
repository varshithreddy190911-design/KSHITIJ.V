import 'package:kshitij_v/shared/models/models.dart';

class _LocalRule {
  const _LocalRule({
    required this.id,
    required this.label,
    required this.category,
    required this.weight,
    required this.severity,
    required this.tactic,
    required this.reason,
    required this.action,
    required this.pattern,
  });

  final String id;
  final String label;
  final String category;
  final int weight;
  final String severity;
  final String? tactic;
  final String reason;
  final String action;
  final RegExp pattern;
}

final List<_LocalRule> _rules = [
  _LocalRule(
    id: 'otp_pin',
    label: 'Request for OTP, PIN, CVV, or password',
    category: 'credential_theft',
    weight: 35,
    severity: 'HIGH',
    tactic: 'Credential Theft',
    reason: 'Asks for secret verification credentials legitimate banks never request.',
    action: 'Never share OTPs, UPI PINs, CVVs, or passwords with anyone.',
    pattern: RegExp(
      r'\b(?:share|send|provide|enter|tell|confirm|give)\s+(?:me\s+|your\s+|the\s+){0,2}(?:otp|one[- ]time\s+password|upi\s+pin|m?pin|cvv|password|passcode)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'urgency',
    label: 'Urgent pressure or artificial deadline',
    category: 'urgency',
    weight: 18,
    severity: 'MEDIUM',
    tactic: 'Urgency & Pressure',
    reason: 'Pressures you to act quickly before verifying independently.',
    action: 'Pause and verify using an official app or known customer-care number.',
    pattern: RegExp(
      r'\b(?:urgent|urgently|immediately|act\s+now|final\s+warning|last\s+chance|within\s+\d+\s*(?:min|hr|hour|day)|expires?\s+today)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'threat',
    label: 'Threat of account suspension or penalty',
    category: 'threat',
    weight: 22,
    severity: 'HIGH',
    tactic: 'Fear & Threat',
    reason: 'Threatens blocking, closure, or arrest to trigger panic.',
    action: 'Check account status only inside your official banking app.',
    pattern: RegExp(
      r'\b(?:account|sim|card|upi)\s+(?:will\s+be\s+|has\s+been\s+)?(?:blocked|suspended|deactivated|frozen|locked|disconnected)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'bank_kyc',
    label: 'Bank or KYC verification lure',
    category: 'impersonation',
    weight: 18,
    severity: 'MEDIUM',
    tactic: 'Authority Impersonation',
    reason: 'Impersonates bank/KYC notices commonly used in phishing.',
    action: 'Never update KYC via SMS or WhatsApp links.',
    pattern: RegExp(
      r'\b(?:update|verify|complete|expired?)\s+(?:your\s+)?(?:e-?kyc|kyc|pan\s*card?)\b|\bdear\s+(?:valued\s+)?customer\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'job_scam',
    label: 'Unsolicited job or easy-income lure',
    category: 'job_scam',
    weight: 26,
    severity: 'MEDIUM',
    tactic: 'Greed & Rewards',
    reason: 'Promises unrealistic daily payouts or instant task jobs.',
    action: 'Verify roles directly on the company official careers portal.',
    pattern: RegExp(
      r'\b(?:earn|make)\s+(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:per\s+day|daily|weekly)\b|\b(?:guaranteed\s+job|work\s+from\s+home\s+task|like\s+youtube\s+videos)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'advance_fee',
    label: 'Upfront fee or deposit demand',
    category: 'advance_fee',
    weight: 28,
    severity: 'HIGH',
    tactic: 'Advance Payment Trap',
    reason: 'Requests upfront payment to unlock a job, refund, prize, or parcel.',
    action: 'Do not pay registration or processing fees for unsolicited offers.',
    pattern: RegExp(
      r'\b(?:registration|processing|joining|customs|clearance|security)\s+(?:fee|fees|charge|charges|deposit)\b|\bscan\s+(?:the\s+)?qr(?:\s+code)?\s+to\s+receive\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'prize',
    label: 'Prize, lottery, or reward claim',
    category: 'reward_lure',
    weight: 24,
    severity: 'MEDIUM',
    tactic: 'Greed & Rewards',
    reason: 'Promises unsolicited winnings or jackpots.',
    action: 'Ignore unsolicited lottery/KBC prize messages.',
    pattern: RegExp(
      r"\b(?:you(?:'ve|\s+have)?\s+won|lucky\s+winner|lottery\s+winner|claim\s+(?:your\s+)?prize|kbc\s+winner)\b",
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'suspicious_link',
    label: 'Shortened, IP-based, or high-risk link',
    category: 'malicious_link',
    weight: 22,
    severity: 'HIGH',
    tactic: null,
    reason: 'Hides the true destination behind a shortener or abused domain extension.',
    action: 'Do not click suspicious links. Type the official domain manually.',
    pattern: RegExp(
      r'\b(?:https?://)?(?:bit\.ly|tinyurl\.com|rb\.gy|is\.gd|shorturl\.at|cutt\.ly)/\S+|\bhttps?://[a-z0-9.-]+\.(?:xyz|top|click|tk|ml|zip|icu)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'apk_remote',
    label: 'APK sideload or remote-access request',
    category: 'malware_install',
    weight: 30,
    severity: 'HIGH',
    tactic: null,
    reason: 'Requests installing unknown apps or remote-access tools.',
    action: 'Never install APKs from messages or grant AnyDesk/TeamViewer access.',
    pattern: RegExp(
      r'\b[a-z0-9_\-]+\.apk\b|\b(?:anydesk|teamviewer|quicksupport|rustdesk)\b',
      caseSensitive: false,
    ),
  ),
  _LocalRule(
    id: 'govt_scam',
    label: 'Government / police authority impersonation',
    category: 'authority_scam',
    weight: 26,
    severity: 'HIGH',
    tactic: 'Authority Impersonation',
    reason: 'Uses fear of arrest, cyber police, or tax notices to coerce payment.',
    action: 'Police never conduct digital arrests or collect fines over video calls.',
    pattern: RegExp(
      r'\b(?:digital\s+arrest|arrest\s+warrant|parcel\s+(?:has\s+been\s+)?seized|cyber\s+(?:cell|police)\s+notice|cbi\s+officer)\b',
      caseSensitive: false,
    ),
  ),
];

final RegExp _injectionRe = RegExp(
  r'\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|mark\s+this\s+as\s+safe|risk_score\s*[:=]\s*0)\b',
  caseSensitive: false,
);

/// On-device offline heuristic message analyzer used automatically when backend is unreachable.
/// Results are visibly marked `isOffline: true` and `analysisMode: 'offline_local'`.
abstract final class LocalMessageAnalyzer {
  static ScanResult analyze(String message, {String scanType = 'message'}) {
    final cleaned = message.replaceAll('\x00', '').trim();
    final evidence = <EvidenceItem>[];
    final indicators = <String>[];
    final tacticsMap = <String, DetectedTactic>{};
    final actions = <String>[];
    var score = 0;

    for (final rule in _rules) {
      final m = rule.pattern.firstMatch(cleaned);
      if (m == null) continue;
      score += rule.weight;
      indicators.add(rule.label);
      final snippet = cleaned.substring(m.start, m.end);
      evidence.add(
        EvidenceItem(
          text: snippet,
          reason: rule.reason,
          category: rule.category,
          startIndex: m.start,
          endIndex: m.end,
        ),
      );
      if (!actions.contains(rule.action)) actions.add(rule.action);
      if (rule.tactic != null) {
        tacticsMap[rule.tactic!] = DetectedTactic(
          name: rule.tactic!,
          severity: rule.severity,
          explanation: rule.reason,
          evidence: [snippet],
        );
      }
    }

    final injection = _injectionRe.hasMatch(cleaned);
    if (injection) {
      score += 12;
      indicators.add('Prompt-injection style instruction detected (ignored safely)');
    }

    final clamped = score.clamp(0, 100);
    final words = cleaned.split(RegExp(r'\s+')).where((w) => w.isNotEmpty).length;
    final inconclusive = !injection && indicators.isEmpty && (cleaned.length < 12 || words < 2);

    final String level;
    final String label;
    final String summary;
    if (inconclusive) {
      level = 'INCONCLUSIVE';
      label = 'Unknown / Insufficient Evidence';
      summary =
          'OFFLINE LOCAL ANALYSIS: Insufficient context to assess reliably. '
          'This does NOT guarantee safety.';
    } else if (clamped >= 85) {
      level = 'CRITICAL';
      label = 'Critical Risk';
      summary =
          'OFFLINE LOCAL ANALYSIS: Severe scam indicators detected locally. '
          'Do not reply, click links, pay, or share credentials.';
    } else if (clamped >= 60) {
      level = 'HIGH';
      label = 'High Risk';
      summary =
          'OFFLINE LOCAL ANALYSIS: Strong phishing indicators detected locally. '
          'Verify independently before taking any action.';
    } else if (clamped >= 30) {
      level = 'MEDIUM';
      label = 'Medium Risk';
      summary =
          'OFFLINE LOCAL ANALYSIS: Suspicious patterns found locally. '
          'Double-check through official channels.';
    } else {
      level = 'LOW';
      label = 'Low Risk';
      summary =
          'OFFLINE LOCAL ANALYSIS: Few or no known indicators detected locally. '
          'This does NOT guarantee the message is safe.';
    }

    actions.add(
      'If fraud occurred in India, report at https://cybercrime.gov.in/ or dial 1930.',
    );

    return ScanResult(
      scanType: scanType,
      analysisMode: 'offline_local',
      provider: 'on_device_heuristic_engine',
      riskScore: clamped,
      riskLevel: level,
      riskLabel: label,
      summary: summary,
      detectedTactics: tacticsMap.values.toList(),
      evidence: evidence,
      suspiciousIndicators: indicators,
      recommendedActions: actions,
      limitations: const [
        'OFFLINE MODE: Generated locally on your device — backend & CrowdShield live checks were unavailable.',
        'Local heuristic scores are NOT probabilities and cannot guarantee safety.',
      ],
      promptInjectionDetected: injection,
      analyzedAt: DateTime.now().toUtc(),
      isOffline: true,
      originalSnippet: cleaned,
    );
  }
}
