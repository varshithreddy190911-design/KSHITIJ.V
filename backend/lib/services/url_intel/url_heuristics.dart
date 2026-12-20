import 'package:kshitij_v_backend/models/url_models.dart';
import 'package:kshitij_v_backend/services/url_intel/url_validator.dart';

const Set<String> knownShorteners = {
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'shorturl.at',
  'cutt.ly',
  'ow.ly',
  'tiny.cc',
  'goo.gl',
  'v.gd',
  't.ly',
  'lnkd.in',
  'buff.ly',
  'rebrand.ly',
  'bl.ink',
  's.id',
  'short.io',
  'tr.im',
};

const Set<String> highRiskTlds = {
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'support',
  'verify',
  'icu',
  'buzz',
  'work',
  'rest',
};

const List<String> brandKeywords = [
  'sbi',
  'hdfc',
  'icici',
  'axisbank',
  'kotak',
  'pnb',
  'paytm',
  'phonepe',
  'gpay',
  'upi',
  'kyc',
  'aadhaar',
  'incometax',
  'paypal',
  'amazon',
  'google',
  'microsoft',
  'apple',
  'netflix',
  'whatsapp',
  'facebook',
  'instagram',
  'bank',
];

const Set<String> officialAllowlist = {
  'onlinesbi.sbi',
  'sbi.co.in',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'kotak.com',
  'pnbindia.in',
  'paytm.com',
  'phonepe.com',
  'pay.google.com',
  'google.com',
  'paypal.com',
  'amazon.in',
  'amazon.com',
  'microsoft.com',
  'apple.com',
  'netflix.com',
  'whatsapp.com',
  'facebook.com',
  'instagram.com',
  'incometax.gov.in',
  'uidai.gov.in',
  'cybercrime.gov.in',
  'sancharsaathi.gov.in',
};

const List<String> suspiciousPathKeywords = [
  'login',
  'signin',
  'verify',
  'kyc',
  'otp',
  'update-password',
  'reset-password',
  'password',
  'refund',
  'wallet',
  'unlock',
  'suspended',
  'confirm',
  'account-check',
];

const Set<String> openRedirectParams = {
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'url',
  'return',
  'return_to',
  'goto',
  'dest',
  'destination',
};

final RegExp _percentEncodingRe = RegExp(r'%[0-9a-fA-F]{2}');
const Set<int> _standardPorts = {80, 443};

String _registrableSuffix(String hostname) {
  final labels = hostname
      .replaceAll(RegExp(r'\.+$'), '')
      .split('.')
      .where((l) => l.isNotEmpty)
      .toList();
  if (labels.length <= 2) return labels.join('.');
  const sld = {'co', 'gov', 'org', 'ac', 'net', 'edu', 'nic'};
  if (labels.length >= 3 &&
      sld.contains(labels[labels.length - 2]) &&
      labels.last.length == 2) {
    return labels.sublist(labels.length - 3).join('.');
  }
  return labels.sublist(labels.length - 2).join('.');
}

bool _isShortener(String hostname) {
  final clean = hostname.replaceAll(RegExp(r'\.+$'), '');
  return knownShorteners.contains(clean) ||
      knownShorteners.any((s) => clean.endsWith('.$s'));
}

bool _hasMixedScripts(String hostname) {
  var hasLatin = false;
  var hasConfusable = false;
  for (final code in hostname.runes) {
    if ((code >= 0x0041 && code <= 0x005A) ||
        (code >= 0x0061 && code <= 0x007A)) {
      hasLatin = true;
    } else if ((code >= 0x0400 && code <= 0x04FF) ||
        (code >= 0x0370 && code <= 0x03FF)) {
      hasConfusable = true;
    }
  }
  return hasLatin && hasConfusable;
}

class UrlHeuristicResult {
  const UrlHeuristicResult({
    required this.components,
    required this.indicators,
    required this.riskScore,
    required this.riskLevel,
    required this.riskLabel,
  });

  final UrlComponents components;
  final List<UrlIndicator> indicators;
  final int riskScore;
  final String riskLevel;
  final String riskLabel;
}

UrlHeuristicResult analyzeUrlHeuristics(ParsedUrlInfo info) {
  final indicators = <UrlIndicator>[];
  var score = 0;

  void add(
    String id,
    String title,
    String severity,
    String category,
    int weight,
    String evidence,
    String explanation,
  ) {
    score += weight;
    indicators.add(
      UrlIndicator(
        id: id,
        title: title,
        severity: severity,
        category: category,
        evidence: evidence,
        explanation: explanation,
      ),
    );
  }

  final shortener = _isShortener(info.hostname);

  if (info.isPrivateOrReserved) {
    add(
      'private_or_reserved_target',
      'Private, loopback, or internal host detected',
      'HIGH',
      'ssrf_risk',
      45,
      info.hostname,
      'This URL points to a local, private, link-local, or reserved internal address. '
      'KSHITIJ.V never fetches user-submitted URLs and blocks internal targets from '
      'external threat-intelligence lookups.',
    );
  }

  if (!info.isHttps) {
    add(
      'unencrypted_http',
      'Unencrypted HTTP connection',
      'MEDIUM',
      'transport_security',
      18,
      '${info.scheme}://',
      'HTTP sends data without encryption, making traffic vulnerable to interception '
      'or tampering. Note that HTTPS alone also does NOT guarantee a site is legitimate.',
    );
  }

  if (info.isIpLiteral) {
    if (info.isObfuscatedIp) {
      add(
        'obfuscated_ip_host',
        'Obfuscated IP address format in hostname',
        'HIGH',
        'obfuscation',
        35,
        info.hostname,
        'Uses a decimal, hexadecimal, or shorthand IP format to disguise the true '
        'server address and evade simple blocklists.',
      );
    } else {
      add(
        'ip_literal_host',
        'Direct IP address instead of domain name',
        'HIGH',
        'suspicious_host',
        26,
        info.hostname,
        'Legitimate banks, employers, and government services almost never direct '
        'users to raw IP addresses instead of official domain names.',
      );
    }
  }

  if (info.hasUserinfo) {
    add(
      'embedded_userinfo',
      "Embedded '@' credentials or host-spoofing prefix",
      'HIGH',
      'spoofing',
      36,
      'userinfo@hostname',
      "Text before '@' in a URL is treated as username info and ignored as the "
      'destination host — a classic trick to disguise the real domain.',
    );
  }

  if (info.isPunycode) {
    add(
      'punycode_host',
      'Punycode (internationalized) domain detected',
      'HIGH',
      'homoglyph_risk',
      28,
      info.hostname,
      "Domains starting with 'xn--' encode non-ASCII characters that can be used "
      'to visually imitate well-known brands (homograph attacks).',
    );
  }

  if (info.hasNonAsciiHost) {
    final mixed = _hasMixedScripts(info.hostname);
    add(
      'non_ascii_host',
      mixed
          ? 'Mixed-script lookalike characters in hostname'
          : 'Non-ASCII characters in hostname',
      mixed ? 'HIGH' : 'MEDIUM',
      'homoglyph_risk',
      mixed ? 32 : 18,
      info.hostname,
      'Non-Latin characters (such as Cyrillic or Greek letters) inside a hostname '
      'can impersonate legitimate English brand names visually.',
    );
  }

  if (shortener) {
    add(
      'url_shortener',
      'Shortened URL hides true destination',
      'MEDIUM',
      'obfuscation',
      24,
      info.hostname,
      'URL shorteners mask the final destination domain and redirect visitors. '
      'KSHITIJ.V does NOT follow shortened links automatically to protect against '
      'SSRF, tracking, and redirect chains.',
    );
  }

  final registrable = _registrableSuffix(info.hostname);
  if (info.subdomainDepth >= 3) {
    add(
      'excessive_subdomains',
      'Deeply nested subdomains',
      'MEDIUM',
      'spoofing',
      18,
      '${info.subdomainDepth} subdomain levels (${info.hostname})',
      'Attackers frequently prepend trusted words inside deep subdomains while the '
      "actual controlling domain is '$registrable'.",
    );
  }

  if (!info.isIpLiteral && !officialAllowlist.contains(registrable)) {
    final hostCompact = info.hostname.replaceAll('-', '').replaceAll('.', '');
    final labels = info.hostname.split('.');
    final prefixLabels =
        labels.length > 1 ? labels.sublist(0, labels.length - 1) : labels;
    final prefixTokens =
        prefixLabels.expand((l) => l.split('-')).toSet();
    final matched = <String>{
      for (final kw in brandKeywords)
        if (prefixTokens.contains(kw) ||
            (kw.length >= 4 && hostCompact.contains(kw)))
          kw,
    }.toList()
      ..sort();

    if (matched.isNotEmpty) {
      final subPart = info.hostname != registrable &&
              info.hostname.length > registrable.length
          ? info.hostname
              .substring(0, info.hostname.length - registrable.length)
          : '';
      final inSubdomain = matched.any(subPart.contains);
      final hasHyphen = info.hostname.contains('-');
      add(
        'brand_impersonation_pattern',
        'Possible brand or banking keyword on unofficial domain',
        (inSubdomain || hasHyphen) ? 'HIGH' : 'MEDIUM',
        'impersonation',
        (inSubdomain || hasHyphen) ? 26 : 18,
        "${matched.take(3).join(', ')} on '$registrable'",
        "Keywords like '${matched.first}' appear on '$registrable', which is not "
        "on KSHITIJ.V's small built-in list of official domains. Verify manually.",
      );
    }
  }

  if (!info.isIpLiteral && info.hostname.contains('.')) {
    final tld = info.hostname.split('.').last;
    if (highRiskTlds.contains(tld)) {
      add(
        'high_risk_tld',
        'Frequently abused top-level domain',
        'MEDIUM',
        'suspicious_tld',
        16,
        '.$tld',
        "The '.$tld' extension is low-cost and heavily abused in short-lived "
        'phishing and scam campaigns, though legitimate sites can also use it.',
      );
    }
  }

  if (info.port != null && !_standardPorts.contains(info.port)) {
    add(
      'non_standard_port',
      'Non-standard network port',
      'MEDIUM',
      'unusual_structure',
      14,
      ':${info.port}',
      'Most legitimate public web services use standard ports 80 (HTTP) or 443 (HTTPS). '
      'Unusual ports can indicate temporary or misconfigured phishing hosts.',
    );
  }

  final lowerPath = info.path.toLowerCase();
  if (lowerPath.endsWith('.apk')) {
    add(
      'apk_download_path',
      'Direct Android APK download link',
      'HIGH',
      'malware_risk',
      32,
      info.path,
      'Links pointing directly to .apk files bypass official app store security checks '
      'and are a common vector for banking malware in India.',
    );
  } else {
    final pathHits =
        suspiciousPathKeywords.where(lowerPath.contains).take(3).toList();
    if (pathHits.isNotEmpty) {
      add(
        'suspicious_path_keywords',
        'Sensitive action keywords in URL path',
        'LOW',
        'phishing_lure',
        10,
        pathHits.join(', '),
        'Terms like login, verify, KYC, or OTP in the path warrant careful checking '
        'of the exact owning domain before entering any information.',
      );
    }
  }

  if (info.query.isNotEmpty) {
    final redirectHits = info.query
        .split('&')
        .map((pair) => pair.split('=').first.toLowerCase())
        .where(openRedirectParams.contains)
        .toSet()
        .toList()
      ..sort();
    if (redirectHits.isNotEmpty) {
      add(
        'open_redirect_parameter',
        'Potential redirect parameter in query string',
        'LOW',
        'redirect_risk',
        10,
        redirectHits.take(3).join(', '),
        "Query parameters such as 'redirect=' or 'next=' can sometimes forward "
        'visitors to a different destination after opening the initial link.',
      );
    }
  }

  final urlLen = info.normalizedUrl.length;
  if (urlLen > 150) {
    add(
      'excessive_url_length',
      'Unusually long URL',
      'LOW',
      'obfuscation',
      8,
      '$urlLen characters',
      'Very long URLs are sometimes used to hide the true domain or push suspicious '
      'parameters out of view on mobile screens.',
    );
  }

  final encCount = _percentEncodingRe.allMatches(info.normalizedUrl).length;
  if (encCount >= 6) {
    add(
      'heavy_percent_encoding',
      'Heavy percent-encoding in URL',
      'MEDIUM',
      'obfuscation',
      12,
      '$encCount encoded sequences',
      "Excessive '%XX' encoding can obscure keywords, redirect targets, or filenames "
      'from casual inspection.',
    );
  }

  final clamped = score.clamp(0, 100);
  final String riskLevel;
  final String riskLabel;
  if (clamped >= 85) {
    riskLevel = 'CRITICAL';
    riskLabel = 'Critical Risk';
  } else if (clamped >= 60) {
    riskLevel = 'HIGH';
    riskLabel = 'High Risk';
  } else if (clamped >= 30) {
    riskLevel = 'MEDIUM';
    riskLabel = 'Suspicious';
  } else {
    riskLevel = 'LOW';
    riskLabel = 'Few Indicators Detected';
  }

  return UrlHeuristicResult(
    components: UrlComponents(
      scheme: info.scheme,
      hostname: info.hostname,
      port: info.port,
      path: info.path,
      queryParamCount: info.queryParamCount,
      hasFragment: info.hasFragment,
      hasUserinfo: info.hasUserinfo,
      isHttps: info.isHttps,
      isIpLiteral: info.isIpLiteral,
      isPrivateOrReservedIp: info.isPrivateOrReserved,
      isPunycode: info.isPunycode,
      hasNonAsciiHost: info.hasNonAsciiHost,
      subdomainDepth: info.subdomainDepth,
      isShortener: shortener,
      urlLength: urlLen,
    ),
    indicators: indicators,
    riskScore: clamped,
    riskLevel: riskLevel,
    riskLabel: riskLabel,
  );
}
