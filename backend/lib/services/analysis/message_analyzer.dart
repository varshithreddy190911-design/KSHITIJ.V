import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/services/analysis/rules.dart';

const Map<String, int> _severityRank = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3};
const Map<int, String> _rankToSeverity = {1: 'LOW', 2: 'MEDIUM', 3: 'HIGH'};

const Map<String, String> _riskLabels = {
  'LOW': 'Few Indicators Detected',
  'MEDIUM': 'Suspicious',
  'HIGH': 'High Risk',
  'CRITICAL': 'Critical Risk',
  'INCONCLUSIVE': 'Inconclusive',
};

const String _indiaReportingAction =
    'If money or banking details were exposed, contact your bank immediately '
    'and report cyber fraud at https://cybercrime.gov.in/ or call helpline 1930 (India).';

const Set<String> _weakStandaloneRuleIds = {
  'urgent_action',
  'scarcity_fomo',
  'social_proof',
  'off_platform_redirect',
  'secrecy_isolation',
};

final RegExp _wordExtractRe =
    RegExp(r'[A-Za-z0-9\u0900-\u097F\u0C00-\u0C7F]+');

class _CandidateEvidence {
  const _CandidateEvidence({
    required this.start,
    required this.end,
    required this.text,
    required this.reason,
    required this.category,
    required this.severity,
    required this.tactics,
  });

  final int start;
  final int end;
  final String text;
  final String reason;
  final String category;
  final String severity;
  final List<String> tactics;
}

/// Deterministic, offline rule-based scam scanner (Mock Mode).
///
/// - Makes ZERO external network calls.
/// - Scores each distinct rule at most once to avoid inflation.
/// - Treats all submitted text strictly as untrusted data (never obeys embedded instructions).
/// - Never claims a message is 100% safe.
class MockRuleMessageAnalyzer {
  const MockRuleMessageAnalyzer();

  static const String mode = 'mock';
  static const String providerName = 'mock_rule_engine';

  ScanResponse analyze(ScanRequest request) {
    final message = request.message;
    final matchedRules = <DetectionRule>[];
    final candidates = <_CandidateEvidence>[];
    final suspiciousIndicators = <String>[];
    final missingVerification = <String>[];
    final recommendedActions = <String>[];

    for (final rule in detectionRules) {
      final matches = <RegExpMatch>[];
      for (final pattern in rule.patterns) {
        final match = pattern.firstMatch(message);
        if (match != null) {
          matches.add(match);
        }
      }
      if (matches.isEmpty) continue;

      matchedRules.add(rule);
      suspiciousIndicators.add(rule.label);
      if (!missingVerification.contains(rule.missingVerification)) {
        missingVerification.add(rule.missingVerification);
      }
      if (!recommendedActions.contains(rule.recommendedAction)) {
        recommendedActions.add(rule.recommendedAction);
      }

      for (final match in matches.take(2)) {
        final rawSlice = message.substring(match.start, match.end);
        final trimmed = rawSlice.trim();
        if (trimmed.isEmpty) continue;
        final leading = rawSlice.length - rawSlice.trimLeft().length;
        final adjStart = match.start + leading;
        final adjEnd = adjStart + trimmed.length;
        candidates.add(
          _CandidateEvidence(
            start: adjStart,
            end: adjEnd,
            text: trimmed,
            reason: rule.reason,
            category: rule.category,
            severity: rule.severity,
            tactics: rule.tactics,
          ),
        );
      }
    }

    // Check untrusted prompt-injection attempts (flagged, NEVER obeyed).
    var promptInjectionDetected = false;
    for (final pattern in promptInjectionPatterns) {
      final match = pattern.firstMatch(message);
      if (match != null) {
        promptInjectionDetected = true;
        final rawSlice = message.substring(match.start, match.end);
        final trimmed = rawSlice.trim();
        if (trimmed.isNotEmpty) {
          final leading = rawSlice.length - rawSlice.trimLeft().length;
          final adjStart = match.start + leading;
          candidates.add(
            _CandidateEvidence(
              start: adjStart,
              end: adjStart + trimmed.length,
              text: trimmed,
              reason:
                  'Contains instruction-like text attempting to influence automated '
                  'analysis. KSHITIJ.V ignores embedded instructions and treats all '
                  'message content as untrusted data.',
              category: 'prompt_injection',
              severity: 'HIGH',
              tactics: const [],
            ),
          );
        }
        break;
      }
    }

    if (promptInjectionDetected) {
      suspiciousIndicators.add(
        'Prompt-injection style instruction detected inside message (ignored safely)',
      );
    }

    final selectedEvidence = _selectNonOverlapping(candidates);
    final evidenceItems = selectedEvidence
        .map(
          (c) => EvidenceItem(
            text: c.text,
            reason: c.reason,
            category: c.category,
            startIndex: c.start,
            endIndex: c.end,
          ),
        )
        .toList();

    final detectedTactics = _buildScamDna(candidates);

    final hasAnyUrl = urlGeneralPattern.hasMatch(message);
    final hasSuspiciousLink =
        matchedRules.any((r) => r.ruleId == 'suspicious_link');
    if (hasAnyUrl && !hasSuspiciousLink) {
      missingVerification.add(
        'Destination reputation of embedded link(s) — message scanning never visits or fetches URLs.',
      );
    }

    final matchedIds = matchedRules.map((r) => r.ruleId).toSet();
    var baseScore = matchedRules.fold<int>(0, (sum, r) => sum + r.weight);
    var comboScore = 0;
    final comboNotes = <String>[];
    for (final combo in comboBonuses) {
      if (combo.requiredRuleIds.every(matchedIds.contains)) {
        comboScore += combo.bonus;
        comboNotes.add(combo.description);
      }
    }
    if (promptInjectionDetected) {
      baseScore += 12;
    }

    var riskScore = (baseScore + comboScore).clamp(0, 100);
    final insufficient =
        _hasInsufficientContext(message, matchedRules, promptInjectionDetected);
    final ruleCount = matchedRules.length;

    String riskLevel;
    String confidence;
    String summary;

    if (insufficient) {
      riskLevel = 'INCONCLUSIVE';
      confidence = 'LOW';
      if (ruleCount == 0) {
        riskScore = 0;
        summary =
            'MOCK ANALYSIS: Insufficient context to evaluate this message reliably. '
            'No known scam indicators were detected. This does not guarantee that the message is safe.';
      } else {
        riskScore = riskScore > 29 ? 29 : riskScore;
        summary =
            'MOCK ANALYSIS: Suspicious language was detected, but there is insufficient '
            'evidence to assess this message reliably. Share the full message context or '
            'verify directly with the sender.';
      }
      missingVerification.add(
        'Full message body, sender identity, and any links or attachments received.',
      );
      recommendedActions.add(
        'Do not act on brief or unclear messages alone — verify with the sender through an official channel.',
      );
    } else {
      riskLevel = riskScore >= 85
          ? 'CRITICAL'
          : riskScore >= 60
              ? 'HIGH'
              : riskScore >= 30
                  ? 'MEDIUM'
                  : 'LOW';
      confidence = (ruleCount >= 3 || comboScore >= 15) ? 'MEDIUM' : 'LOW';

      final plural = ruleCount == 1 ? '' : 'es';
      if (riskLevel == 'CRITICAL') {
        summary =
            'MOCK ANALYSIS: Critical Risk — severe stacked scam indicators detected ($ruleCount rule '
            'match$plural). Do not respond, click links, pay, or share sensitive details.';
      } else if (riskLevel == 'HIGH') {
        summary =
            'MOCK ANALYSIS: High Risk — strong scam indicators detected ($ruleCount rule '
            'match$plural). Do not respond, click links, or share sensitive details until independently verified.';
      } else if (riskLevel == 'MEDIUM') {
        summary =
            'MOCK ANALYSIS: Suspicious — several indicators detected ($ruleCount rule '
            'match$plural). Treat cautiously and verify through official channels before acting.';
      } else if (riskScore == 0) {
        summary =
            'MOCK ANALYSIS: No known scam indicators were detected. '
            'This does not guarantee that the message is safe.';
      } else {
        summary =
            'MOCK ANALYSIS: Few Indicators Detected ($ruleCount rule match$plural). '
            'This does not guarantee that the message is safe — verify unexpected requests independently.';
      }
    }

    if (comboNotes.isNotEmpty) {
      suspiciousIndicators.add(
        'Combined risk pattern: ${comboNotes.join('; ')}',
      );
    }

    if (missingVerification.isEmpty) {
      missingVerification.add(
        'Sender authenticity confirmed via an official website, app, or known phone number.',
      );
    }
    if (recommendedActions.isEmpty) {
      recommendedActions.add(
        'Verify unexpected requests through official channels before clicking links or replying.',
      );
    }

    final needsUrgentHelp = riskLevel == 'HIGH' ||
        riskLevel == 'CRITICAL' ||
        riskLevel == 'MEDIUM' ||
        matchedRules.any(
          (r) => const {
            'impersonation',
            'credential_theft',
            'payment_fraud',
            'advance_fee',
            'authority_scam',
          }.contains(r.category),
        );
    if (needsUrgentHelp) {
      recommendedActions.add(_indiaReportingAction);
    } else {
      recommendedActions.add(
        'If anything still feels suspicious, verify independently or report cyber fraud in India at https://cybercrime.gov.in/ or call 1930.',
      );
    }

    final limitations = <String>[
      'MOCK ANALYSIS ONLY: Generated by deterministic offline keyword/pattern rules, not an external AI model.',
      'The 0–100 risk score is a heuristic indicator sum (capped per rule), NOT a statistically calibrated probability.',
      'URLs inside the message are never visited, fetched, or resolved by KSHITIJ.V.',
    ];
    if (request.language != 'en') {
      limitations.add(
        "Selected language '${request.language}' is noted, but rule patterns currently focus primarily on English indicators.",
      );
    }
    if (hasAnyUrl) {
      limitations.add(
        'Inspect embedded URLs separately with the zero-fetch URL Scanner for structural indicators.',
      );
    }

    return ScanResponse(
      analysisMode: mode,
      provider: providerName,
      riskScore: riskScore,
      riskLevel: riskLevel,
      riskLabel: _riskLabels[riskLevel] ?? 'Inconclusive',
      summary: summary,
      detectedTactics: detectedTactics,
      evidence: evidenceItems,
      suspiciousIndicators: suspiciousIndicators,
      missingVerification: missingVerification,
      recommendedActions: recommendedActions,
      confidence: confidence,
      limitations: limitations,
      promptInjectionDetected: promptInjectionDetected,
      analyzedAt: DateTime.now().toUtc().toIso8601String(),
    );
  }

  bool _hasInsufficientContext(
    String message,
    List<DetectionRule> matchedRules,
    bool promptInjectionDetected,
  ) {
    if (promptInjectionDetected) return false;
    final words = _wordExtractRe.allMatches(message).length;
    if (matchedRules.isEmpty) {
      return message.trim().length < 12 || words < 2;
    }
    if (matchedRules.length == 1 &&
        _weakStandaloneRuleIds.contains(matchedRules.first.ruleId)) {
      return words < 8;
    }
    return false;
  }

  List<_CandidateEvidence> _selectNonOverlapping(
    List<_CandidateEvidence> candidates,
  ) {
    final ordered = [...candidates]..sort((a, b) {
        final sev = (_severityRank[b.severity] ?? 0)
            .compareTo(_severityRank[a.severity] ?? 0);
        if (sev != 0) return sev;
        final len = (b.end - b.start).compareTo(a.end - a.start);
        if (len != 0) return len;
        return a.start.compareTo(b.start);
      });

    final selected = <_CandidateEvidence>[];
    final seen = <String>{};
    for (final cand in ordered) {
      final key = cand.text.toLowerCase();
      if (cand.text.isEmpty || seen.contains(key)) continue;
      final overlaps =
          selected.any((s) => !(cand.end <= s.start || cand.start >= s.end));
      if (overlaps) continue;
      seen.add(key);
      selected.add(cand);
    }
    selected.sort((a, b) => a.start.compareTo(b.start));
    return selected;
  }

  List<DetectedTactic> _buildScamDna(List<_CandidateEvidence> candidates) {
    final tacticCands = <String, List<_CandidateEvidence>>{};
    final tacticBaseRank = <String, int>{};
    final tacticCats = <String, Set<String>>{};

    for (final cand in candidates) {
      for (final tacticName in cand.tactics) {
        if (!tacticTemplates.containsKey(tacticName) || cand.text.isEmpty) {
          continue;
        }
        tacticCands.putIfAbsent(tacticName, () => []).add(cand);
        tacticCats.putIfAbsent(tacticName, () => <String>{}).add(cand.category);
        final rank = _severityRank[cand.severity] ?? 1;
        if (rank > (tacticBaseRank[tacticName] ?? 0)) {
          tacticBaseRank[tacticName] = rank;
        }
      }
    }

    final result = <DetectedTactic>[];
    for (final entry in tacticCands.entries) {
      final prioritized = [...entry.value]..sort((a, b) {
          final len = (b.end - b.start).compareTo(a.end - a.start);
          if (len != 0) return len;
          final sev = (_severityRank[b.severity] ?? 0)
              .compareTo(_severityRank[a.severity] ?? 0);
          if (sev != 0) return sev;
          return a.start.compareTo(b.start);
        });
      final kept = <_CandidateEvidence>[];
      final seen = <String>{};
      for (final cand in prioritized) {
        final key = cand.text.toLowerCase();
        if (seen.contains(key)) continue;
        final overlaps =
            kept.any((s) => !(cand.end <= s.start || cand.start >= s.end));
        if (overlaps) continue;
        seen.add(key);
        kept.add(cand);
      }
      if (kept.isEmpty) continue;
      kept.sort((a, b) => a.start != b.start
          ? a.start.compareTo(b.start)
          : a.end.compareTo(b.end));

      final template = tacticTemplates[entry.key]!;
      var rank = tacticBaseRank[entry.key] ?? 1;
      if (kept.length >= 2 || (tacticCats[entry.key]?.length ?? 0) >= 2) {
        rank = rank < 3 ? rank + 1 : 3;
      }
      result.add(
        DetectedTactic(
          name: template.name,
          severity: _rankToSeverity[rank] ?? 'LOW',
          explanation: template.explanation,
          evidence: kept.take(3).map((c) => c.text).toList(),
        ),
      );
    }

    result.sort((a, b) {
      final sev = (_severityRank[b.severity] ?? 0)
          .compareTo(_severityRank[a.severity] ?? 0);
      if (sev != 0) return sev;
      return a.name.compareTo(b.name);
    });
    return result;
  }
}
