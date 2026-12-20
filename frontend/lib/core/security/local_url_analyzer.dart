import 'package:kshitij_v/shared/models/models.dart';

/// Pure string-based zero-fetch offline URL analyzer for Flutter.
/// NEVER opens, fetches, follows redirects, or resolves DNS for submitted URLs.
abstract final class LocalUrlAnalyzer {
  static const _shorteners = {
    'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'shorturl.at',
    'cutt.ly', 'ow.ly', 'tiny.cc', 'goo.gl', 'v.gd', 't.ly',
  };
  static const _badTlds = {
    'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'verify', 'icu', 'buzz',
  };
  static const _brands = [
    'sbi', 'hdfc', 'icici', 'axisbank', 'paytm', 'phonepe', 'gpay', 'kyc',
    'aadhaar', 'incometax', 'paypal', 'amazon', 'google', 'microsoft', 'apple', 'whatsapp',
  ];
  static const _allowlist = {
    'onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com',
    'paytm.com', 'phonepe.com', 'google.com', 'paypal.com', 'amazon.in',
    'amazon.com', 'microsoft.com', 'apple.com', 'whatsapp.com', 'incometax.gov.in',
    'uidai.gov.in', 'cybercrime.gov.in', 'sancharsaathi.gov.in',
  };

  static ScanResult analyze(String rawUrl) {
    final trimmed = rawUrl.trim();
    if (trimmed.isEmpty) {
      throw const FormatException('Please enter a URL to inspect.');
    }
    if (trimmed.contains(r'\')) {
      throw const FormatException('URL contains a backslash (host-spoofing trick).');
    }
    final schemeMatch = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.\-]*):').firstMatch(trimmed);
    if (schemeMatch == null) {
      throw const FormatException('URL must start with http:// or https://.');
    }
    final scheme = schemeMatch.group(1)!.toLowerCase();
    if (scheme != 'http' && scheme != 'https') {
      throw FormatException("Unsafe or unsupported scheme '$scheme:'.");
    }

    final afterScheme = trimmed.substring(scheme.length + 1);
    if (!afterScheme.startsWith('//')) {
      throw const FormatException('URL must use http:// or https:// format.');
    }
    final rest = afterScheme.substring(2);
    final delim = rest.indexOf(RegExp(r'[/?#]'));
    final authority = delim >= 0 ? rest.substring(0, delim) : rest;
    final pathAndMore = delim >= 0 ? rest.substring(delim) : '/';
    final hasUserinfo = authority.contains('@');
    final hostPort = hasUserinfo ? authority.split('@').last : authority;
    final host = hostPort.split(':').first.toLowerCase();
    final defanged = '${scheme == 'https' ? 'hxxps' : 'hxxp'}://${authority.replaceAll('.', '[.]')}$pathAndMore';

    final indicators = <String>[];
    final evidence = <EvidenceItem>[];
    var score = 0;

    void flag(String title, String cat, int weight, String ev, String reason) {
      score += weight;
      indicators.add(title);
      evidence.add(EvidenceItem(text: ev, reason: reason, category: cat));
    }

    if (scheme != 'https') {
      flag('Unencrypted HTTP scheme', 'transport', 18, 'http://', 'Traffic is unencrypted. Note HTTPS alone never proves legitimacy.');
    }
    if (hasUserinfo) {
      flag("Embedded '@' host-spoofing prefix", 'spoofing', 36, 'userinfo@host', 'Text before @ hides the true destination domain.');
    }
    if (host.contains('xn--')) {
      flag('Punycode internationalized domain', 'homoglyph', 28, host, 'Encoded xn-- domains can visually imitate trusted brands.');
    }
    if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(host) ||
        host == 'localhost' ||
        host.startsWith('127.') ||
        host.startsWith('10.') ||
        host.startsWith('192.168.') ||
        host.startsWith('169.254.')) {
      flag('Direct IP or local/internal address', 'ssrf_or_ip', 32, host, 'Legitimate public services rarely direct users to raw or internal IPs.');
    }
    if (_shorteners.contains(host)) {
      flag('URL shortener hides destination', 'obfuscation', 24, host, 'Shortened links mask the real destination; KSHITIJ.V never follows redirects.');
    }
    final labels = host.split('.');
    final regDomain = labels.length >= 2 ? labels.sublist(labels.length - 2).join('.') : host;
    if (!_allowlist.contains(regDomain)) {
      final hit = _brands.where((b) => host.replaceAll('-', '').contains(b)).toList();
      if (hit.isNotEmpty) {
        flag('Possible brand keyword on unofficial domain', 'impersonation', 26, '${hit.first} on $regDomain', 'Verify manually by typing the official website address directly.');
      }
    }
    final tld = labels.last;
    if (_badTlds.contains(tld)) {
      flag('Frequently abused TLD (.$tld)', 'tld', 16, '.$tld', 'Low-cost extensions are commonly abused in phishing campaigns.');
    }
    if (pathAndMore.toLowerCase().contains('.apk')) {
      flag('Direct Android APK download path', 'malware', 32, '.apk', 'Sideloaded APK links are a frequent banking malware vector.');
    }
    if (trimmed.length > 150) {
      flag('Unusually long URL', 'obfuscation', 8, '${trimmed.length} chars', 'Long URLs can hide the true domain on mobile screens.');
    }

    final clamped = score.clamp(0, 100);
    final level = clamped >= 85
        ? 'CRITICAL'
        : clamped >= 60
            ? 'HIGH'
            : clamped >= 30
                ? 'MEDIUM'
                : 'LOW';

    return ScanResult(
      scanType: 'url',
      analysisMode: 'offline_local',
      provider: 'on_device_zero_fetch_url_engine',
      riskScore: clamped,
      riskLevel: level,
      riskLabel: level == 'CRITICAL'
          ? 'Critical Risk'
          : level == 'HIGH'
              ? 'High Risk'
              : level == 'MEDIUM'
                  ? 'Medium Risk'
                  : 'Low Risk',
      summary: clamped == 0
          ? 'OFFLINE LOCAL ANALYSIS: No structural indicators detected offline. This does NOT guarantee the URL is safe.'
          : 'OFFLINE LOCAL ANALYSIS: ${indicators.length} structural indicator(s) flagged without opening or fetching the URL.',
      evidence: evidence,
      suspiciousIndicators: indicators,
      recommendedActions: const [
        'Never click suspicious or shortened links directly.',
        'Manually type the official domain into your browser.',
        'If compromised, report cyber fraud at https://cybercrime.gov.in/ or call 1930.',
      ],
      limitations: const [
        'OFFLINE MODE: Backend threat-intelligence APIs were unavailable. Inspected strictly via local string heuristics.',
        'KSHITIJ.V never opens, fetches, follows redirects, or performs DNS lookup on user-submitted URLs.',
      ],
      analyzedAt: DateTime.now().toUtc(),
      isOffline: true,
      defangedUrl: defanged,
    );
  }
}
