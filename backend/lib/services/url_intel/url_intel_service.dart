import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:kshitij_v_backend/models/url_models.dart';
import 'package:kshitij_v_backend/services/url_intel/url_heuristics.dart';
import 'package:kshitij_v_backend/services/url_intel/url_validator.dart';

class UrlIntelService {
  const UrlIntelService(this._settings, {http.Client? httpClient})
      : _client = httpClient;

  static const _logger = SafeLogger('kshitijv.url_intel');
  static const _safeBrowsingEndpoint =
      'https://safebrowsing.googleapis.com/v4/threatMatches:find';
  static const _virusTotalBase = 'https://www.virustotal.com/api/v3/urls';

  final AppSettings _settings;
  final http.Client? _client;

  Future<({UrlCheckResponse response, ParsedUrlInfo info})> analyze(
    UrlCheckRequest request,
  ) async {
    final info = validateAndParseUrl(request.url);
    final heur = analyzeUrlHeuristics(info);

    final gsb = await _checkSafeBrowsing(
      info.normalizedUrl,
      externalConsent: request.externalLookupConsent,
      isPrivateTarget: info.isPrivateOrReserved,
    );
    final vt = await _checkVirusTotal(
      info.normalizedUrl,
      externalConsent: request.externalLookupConsent,
      isPrivateTarget: info.isPrivateOrReserved,
    );
    final threatIntel = [gsb, vt];

    final anyExternalRan = threatIntel
        .any((t) => const {'clean', 'flagged', 'error'}.contains(t.status));
    final analysisMode = anyExternalRan ? 'hybrid' : 'heuristic_only';
    final anyFlagged = threatIntel.any((t) => t.status == 'flagged');

    var score = heur.riskScore;
    var riskLevel = heur.riskLevel;
    var riskLabel = heur.riskLabel;
    if (anyFlagged) {
      score = score < 85 ? 85 : score;
      riskLevel = 'CRITICAL';
      riskLabel = 'Critical Risk';
    }

    final indicatorCount = heur.indicators.length;
    final plural = indicatorCount == 1 ? '' : 's';
    final String summary;
    if (anyFlagged) {
      summary =
          'External threat intelligence flagged this URL as potentially malicious. '
          'Do not open it or enter any personal or banking information.';
    } else if (riskLevel == 'CRITICAL') {
      summary =
          'Critical Risk — $indicatorCount severe structural indicator$plural detected offline. '
          'Do not open this link.';
    } else if (riskLevel == 'HIGH') {
      summary =
          'High Risk — $indicatorCount suspicious structural indicator$plural detected offline. '
          'Do not open this link without independent verification through official channels.';
    } else if (riskLevel == 'MEDIUM') {
      summary =
          'Suspicious — $indicatorCount structural indicator$plural warrant caution. '
          'Verify the destination domain directly via an official website or app before clicking.';
    } else if (score == 0) {
      summary =
          'No known structural scam indicators were detected offline. '
          'This does NOT guarantee that the URL is safe.';
    } else {
      summary =
          'Few Indicators Detected ($indicatorCount offline indicator$plural). '
          'This does NOT guarantee that the URL is safe.';
    }

    final recommendedActions = <String>[];
    final ids = heur.indicators.map((i) => i.id).toSet();
    if (anyFlagged || riskLevel == 'HIGH' || riskLevel == 'CRITICAL') {
      recommendedActions.add('Do NOT click, open, or forward this link.');
    }
    if (ids.contains('private_or_reserved_target')) {
      recommendedActions.add(
        'Avoid opening unfamiliar links pointing to local or internal network addresses.',
      );
    }
    if (ids.contains('url_shortener')) {
      recommendedActions.add(
        'Do not follow shortened links blindly. Ask the sender for the full official domain name.',
      );
    }
    if (ids.contains('apk_download_path')) {
      recommendedActions.add(
        'Never install APK files downloaded from messages. Use only official app stores.',
      );
    }
    if (ids.contains('unencrypted_http')) {
      recommendedActions.add(
        'Never enter passwords, OTPs, or payment details on unencrypted HTTP pages.',
      );
    }
    if (ids.contains('brand_impersonation_pattern') ||
        ids.contains('punycode_host')) {
      recommendedActions.add(
        'Manually type the official bank or company address into your browser instead of trusting this link.',
      );
    }
    recommendedActions.add(
      "Check the owning domain carefully (the part immediately before the first '/' and ending TLD).",
    );
    if (riskLevel == 'HIGH' ||
        riskLevel == 'CRITICAL' ||
        riskLevel == 'MEDIUM' ||
        anyFlagged) {
      recommendedActions.add(
        'If you already clicked and shared sensitive details, contact your bank and report at https://cybercrime.gov.in/ or call 1930 (India).',
      );
    } else {
      recommendedActions.add(
        'If anything still feels suspicious, report cyber fraud in India at https://cybercrime.gov.in/ or call 1930.',
      );
    }

    final limitations = <String>[
      'KSHITIJ.V NEVER opens, fetches, follows redirects on, or resolves DNS for user-submitted URLs.',
      'Heuristic structural scores (0–100) are indicator-based estimates, NOT calibrated probabilities.',
      'HTTPS encryption only protects data in transit — phishing websites frequently use valid HTTPS certificates.',
    ];
    if (!anyExternalRan) {
      if (info.isPrivateOrReserved) {
        limitations.add(
          'External threat-intelligence lookups were skipped because this is a private, loopback, or internal target.',
        );
      } else if (!_settings.urlIntelEnabled) {
        limitations.add(
          'External threat-intelligence providers (Google Safe Browsing, VirusTotal) are disabled by default.',
        );
      } else if (!request.externalLookupConsent) {
        limitations.add(
          'External threat-intelligence lookups were not performed because separate third-party sharing consent was not granted.',
        );
      }
    }

    return (
      response: UrlCheckResponse(
        submittedUrl: info.normalizedUrl,
        defangedUrl: info.defangedUrl,
        analysisMode: analysisMode,
        riskScore: score,
        riskLevel: riskLevel,
        riskLabel: riskLabel,
        summary: summary,
        components: heur.components,
        indicators: heur.indicators,
        threatIntelligence: threatIntel,
        recommendedActions: recommendedActions,
        limitations: limitations,
        analyzedAt: DateTime.now().toUtc().toIso8601String(),
      ),
      info: info,
    );
  }

  Future<ThreatIntelProviderResult> _checkSafeBrowsing(
    String url, {
    required bool externalConsent,
    required bool isPrivateTarget,
  }) async {
    const provider = 'google_safe_browsing';
    const displayName = 'Google Safe Browsing';

    if (!_settings.urlIntelEnabled) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'disabled',
        summary: 'Disabled by default (URL_INTEL_ENABLED is false).',
      );
    }
    if (!_settings.hasSafeBrowsingKey) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'unconfigured',
        summary:
            'Not configured — add GOOGLE_SAFE_BROWSING_API_KEY to backend/.env.',
      );
    }
    if (isPrivateTarget) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'skipped_private_target',
        summary:
            'Skipped — private, loopback, or internal addresses are never sent to external providers.',
      );
    }
    if (!externalConsent) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'consent_required',
        summary:
            'Not queried — explicit third-party lookup consent was not granted.',
      );
    }

    final client = _client ?? http.Client();
    final ownsClient = _client == null;
    try {
      final uri = Uri.parse(_safeBrowsingEndpoint).replace(
        queryParameters: {'key': _settings.googleSafeBrowsingApiKey!.trim()},
      );
      final req = http.Request('POST', uri)
        ..followRedirects = false
        ..headers['Content-Type'] = 'application/json'
        ..body = jsonEncode({
          'client': {'clientId': 'kshitij-v', 'clientVersion': '1.0.0'},
          'threatInfo': {
            'threatTypes': [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            'platformTypes': ['ANY_PLATFORM'],
            'threatEntryTypes': ['URL'],
            'threatEntries': [
              {'url': url},
            ],
          },
        });
      final streamed = await client.send(req).timeout(const Duration(seconds: 5));
      final resp = await http.Response.fromStream(streamed);
      if (resp.statusCode != 200) {
        _logger.warn('safe_browsing_http_error', {'status': resp.statusCode});
        return ThreatIntelProviderResult(
          provider: provider,
          displayName: displayName,
          status: 'error',
          summary: 'Lookup unavailable (HTTP ${resp.statusCode}).',
        );
      }
      final data = jsonDecode(resp.body);
      final matches =
          (data is Map<String, dynamic> ? data['matches'] : null) as List<dynamic>? ??
              const [];
      if (matches.isNotEmpty) {
        final types = matches
            .whereType<Map<String, dynamic>>()
            .map((m) => m['threatType']?.toString() ?? 'UNKNOWN_THREAT')
            .toSet()
            .toList()
          ..sort();
        return ThreatIntelProviderResult(
          provider: provider,
          displayName: displayName,
          status: 'flagged',
          summary:
              'Flagged by Google Safe Browsing (${types.length} threat type(s)).',
          details: types,
        );
      }
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'clean',
        summary:
            'No matches listed in Google Safe Browsing at this time. This does NOT guarantee the URL is safe.',
      );
    } on TimeoutException {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'error',
        summary: 'Lookup timed out. Try again later.',
      );
    } on SocketException {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'error',
        summary: 'Lookup unavailable due to a network error.',
      );
    } finally {
      if (ownsClient) client.close();
    }
  }

  Future<ThreatIntelProviderResult> _checkVirusTotal(
    String url, {
    required bool externalConsent,
    required bool isPrivateTarget,
  }) async {
    const provider = 'virustotal';
    const displayName = 'VirusTotal';

    if (!_settings.urlIntelEnabled) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'disabled',
        summary: 'Disabled by default (URL_INTEL_ENABLED is false).',
      );
    }
    if (!_settings.hasVirusTotalKey) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'unconfigured',
        summary: 'Not configured — add VIRUSTOTAL_API_KEY to backend/.env.',
      );
    }
    if (isPrivateTarget) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'skipped_private_target',
        summary:
            'Skipped — private, loopback, or internal addresses are never sent to external providers.',
      );
    }
    if (!externalConsent) {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'consent_required',
        summary:
            'Not queried — explicit third-party lookup consent was not granted.',
      );
    }

    final urlId =
        base64Url.encode(utf8.encode(url)).replaceAll(RegExp(r'=+$'), '');
    final client = _client ?? http.Client();
    final ownsClient = _client == null;
    try {
      final req = http.Request('GET', Uri.parse('$_virusTotalBase/$urlId'))
        ..followRedirects = false
        ..headers['x-apikey'] = _settings.virusTotalApiKey!.trim()
        ..headers['Accept'] = 'application/json';
      final streamed = await client.send(req).timeout(const Duration(seconds: 6));
      final resp = await http.Response.fromStream(streamed);
      if (resp.statusCode == 404) {
        return const ThreatIntelProviderResult(
          provider: provider,
          displayName: displayName,
          status: 'clean',
          summary:
              'URL has no existing VirusTotal report. Absence of a report does NOT mean it is safe.',
        );
      }
      if (resp.statusCode != 200) {
        _logger.warn('virustotal_http_error', {'status': resp.statusCode});
        return ThreatIntelProviderResult(
          provider: provider,
          displayName: displayName,
          status: 'error',
          summary: 'Lookup unavailable (HTTP ${resp.statusCode}).',
        );
      }
      final data = jsonDecode(resp.body) as Map<String, dynamic>?;
      final attrs = (data?['data'] as Map<String, dynamic>?)?['attributes']
          as Map<String, dynamic>?;
      final stats = attrs?['last_analysis_stats'] as Map<String, dynamic>? ?? {};
      final malicious = (stats['malicious'] as num?)?.toInt() ?? 0;
      final suspicious = (stats['suspicious'] as num?)?.toInt() ?? 0;
      final harmless = (stats['harmless'] as num?)?.toInt() ?? 0;

      if (malicious > 0 || suspicious > 0) {
        return ThreatIntelProviderResult(
          provider: provider,
          displayName: displayName,
          status: 'flagged',
          summary:
              'Flagged by VirusTotal engines ($malicious malicious, $suspicious suspicious).',
          details: [
            'Malicious detections: $malicious',
            'Suspicious detections: $suspicious',
          ],
        );
      }
      return ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'clean',
        summary:
            'No malicious or suspicious detections in cached report ($harmless harmless). This does NOT guarantee the URL is safe.',
      );
    } on TimeoutException {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'error',
        summary: 'Lookup timed out. Try again later.',
      );
    } on SocketException {
      return const ThreatIntelProviderResult(
        provider: provider,
        displayName: displayName,
        status: 'error',
        summary: 'Lookup unavailable due to a network error.',
      );
    } finally {
      if (ownsClient) client.close();
    }
  }
}
