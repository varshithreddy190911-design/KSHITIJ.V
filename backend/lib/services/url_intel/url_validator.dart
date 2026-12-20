const Set<String> allowedUrlSchemes = {'http', 'https'};

const Set<String> sensitiveQueryKeys = {
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'authorization',
  'key',
  'api_key',
  'apikey',
  'secret',
  'password',
  'passwd',
  'pwd',
  'pass',
  'otp',
  'pin',
  'code',
  'session',
  'sessionid',
  'sid',
  'sig',
  'signature',
  'jwt',
  'email',
};

const Set<String> internalHostnames = {
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.azure.com',
};

const List<String> internalSuffixes = [
  '.local',
  '.localhost',
  '.internal',
  '.home.arpa',
  '.corp',
  '.lan',
];

final RegExp _decimalIntIpRe = RegExp(r'^\d{1,10}$');
final RegExp _hexIntIpRe = RegExp(r'^0x[0-9a-f]{1,8}$', caseSensitive: false);
final RegExp _octalOrMixedIpv4Re = RegExp(
  r'^(?:0[0-7]*|0x[0-9a-f]+|\d+)(?:\.(?:0[0-7]*|0x[0-9a-f]+|\d+)){1,3}$',
  caseSensitive: false,
);
final RegExp _schemePrefixRe = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.\-]*):');
final RegExp _ipv4StrictRe = RegExp(
  r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$',
);

class UnsafeUrlException implements Exception {
  const UnsafeUrlException(this.message);
  final String message;

  @override
  String toString() => message;
}

/// Parsed URL metadata derived purely from string inspection (ZERO DNS/HTTP).
class ParsedUrlInfo {
  const ParsedUrlInfo({
    required this.normalizedUrl,
    required this.defangedUrl,
    required this.redactedForLog,
    required this.scheme,
    required this.hostname,
    this.port,
    required this.path,
    required this.query,
    required this.queryParamCount,
    required this.hasFragment,
    required this.hasUserinfo,
    required this.isHttps,
    required this.isIpLiteral,
    required this.isObfuscatedIp,
    required this.isPrivateOrReserved,
    required this.isPunycode,
    required this.hasNonAsciiHost,
    required this.subdomainDepth,
  });

  final String normalizedUrl;
  final String defangedUrl;
  final String redactedForLog;
  final String scheme;
  final String hostname;
  final int? port;
  final String path;
  final String query;
  final int queryParamCount;
  final bool hasFragment;
  final bool hasUserinfo;
  final bool isHttps;
  final bool isIpLiteral;
  final bool isObfuscatedIp;
  final bool isPrivateOrReserved;
  final bool isPunycode;
  final bool hasNonAsciiHost;
  final int subdomainDepth;
}

/// Parse standard IPv4 octets without DNS lookup.
List<int>? _parseStandardIpv4(String bare) {
  final m = _ipv4StrictRe.firstMatch(bare);
  if (m == null) return null;
  final octets = <int>[];
  for (var i = 1; i <= 4; i++) {
    final s = m.group(i)!;
    if (s.length > 1 && s.startsWith('0')) return null; // octal -> obfuscated
    final v = int.tryParse(s);
    if (v == null || v < 0 || v > 255) return null;
    octets.add(v);
  }
  return octets;
}

/// Parse decimal, hex, or shorthand octal/dotted IPv4 forms without DNS resolution.
List<int>? _parseObfuscatedIpv4(String bare) {
  if (_decimalIntIpRe.hasMatch(bare)) {
    final num = int.tryParse(bare, radix: 10);
    if (num != null && num >= 0 && num <= 0xFFFFFFFF) {
      return [
        (num >> 24) & 0xFF,
        (num >> 16) & 0xFF,
        (num >> 8) & 0xFF,
        num & 0xFF,
      ];
    }
  }
  if (_hexIntIpRe.hasMatch(bare)) {
    final num = int.tryParse(bare.substring(2), radix: 16);
    if (num != null && num >= 0 && num <= 0xFFFFFFFF) {
      return [
        (num >> 24) & 0xFF,
        (num >> 16) & 0xFF,
        (num >> 8) & 0xFF,
        num & 0xFF,
      ];
    }
  }
  if (_octalOrMixedIpv4Re.hasMatch(bare)) {
    final parts = bare.split('.');
    final parsed = <int>[];
    for (final p in parts) {
      int? val;
      if (p.toLowerCase().startsWith('0x')) {
        val = int.tryParse(p.substring(2), radix: 16);
      } else if (p.startsWith('0') && p.length > 1) {
        val = int.tryParse(p, radix: 8);
      } else {
        val = int.tryParse(p, radix: 10);
      }
      if (val == null || val < 0) return null;
      parsed.add(val);
    }
    if (parsed.length == 4 && parsed.every((v) => v <= 255)) return parsed;
    if (parsed.length == 2 && parsed[0] <= 255 && parsed[1] <= 0xFFFFFF) {
      final v = (parsed[0] << 24) | parsed[1];
      return [(v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF];
    }
    if (parsed.length == 3 &&
        parsed[0] <= 255 &&
        parsed[1] <= 255 &&
        parsed[2] <= 0xFFFF) {
      final v = (parsed[0] << 24) | (parsed[1] << 16) | parsed[2];
      return [(v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF];
    }
  }
  return null;
}

bool _isPrivateOrReservedIpv4(List<int> o) {
  final a = o[0], b = o[1], c = o[2];
  if (a == 0) return true; // unspecified 0.0.0.0/8
  if (a == 10) return true; // RFC1918
  if (a == 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a == 127) return true; // loopback
  if (a == 169 && b == 254) return true; // link-local / cloud metadata
  if (a == 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a == 192 && b == 168) return true; // RFC1918
  if (a == 192 && b == 0 && (c == 0 || c == 2)) return true; // TEST-NET-1
  if (a == 198 && (b == 18 || b == 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast / reserved
  return false;
}

bool _isIpv6Literal(String bare) {
  if (!bare.contains(':')) return false;
  return RegExp(r'^[0-9a-fA-F:\.]+$').hasMatch(bare);
}

bool _isPrivateIpv6(String bare) {
  final lower = bare.toLowerCase();
  if (lower == '::1' || lower == '::' || lower == '0:0:0:0:0:0:0:1') {
    return true;
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
  if (lower.startsWith('fe8') ||
      lower.startsWith('fe9') ||
      lower.startsWith('fea') ||
      lower.startsWith('feb')) {
    return true; // link-local
  }
  if (lower.startsWith('ff')) return true; // multicast
  if (lower.startsWith('::ffff:')) {
    final mapped = lower.substring('::ffff:'.length);
    final v4 = _parseStandardIpv4(mapped);
    if (v4 != null) return _isPrivateOrReservedIpv4(v4);
  }
  return false;
}

int _countSubdomainDepth(String hostname, bool isIpLiteral) {
  if (isIpLiteral) return 0;
  final labels = hostname
      .replaceAll(RegExp(r'\.+$'), '')
      .split('.')
      .where((l) => l.isNotEmpty)
      .toList();
  if (labels.length <= 2) return 0;
  const secondLevel = {'co', 'gov', 'org', 'ac', 'net', 'edu', 'nic'};
  if (labels.length >= 3 &&
      secondLevel.contains(labels[labels.length - 2]) &&
      labels.last.length == 2) {
    return (labels.length - 3) < 0 ? 0 : (labels.length - 3);
  }
  return (labels.length - 2) < 0 ? 0 : (labels.length - 2);
}

String defangUrl(String url) {
  var defanged = url.replaceFirst(
    RegExp(r'^https://', caseSensitive: false),
    'hxxps://',
  );
  defanged = defanged.replaceFirst(
    RegExp(r'^http://', caseSensitive: false),
    'hxxp://',
  );
  final schemeEnd = defanged.indexOf('://');
  if (schemeEnd >= 0) {
    final afterScheme = defanged.substring(schemeEnd + 3);
    final pathStart = afterScheme.indexOf(RegExp(r'[/?#]'));
    final authority =
        pathStart >= 0 ? afterScheme.substring(0, pathStart) : afterScheme;
    final rest = pathStart >= 0 ? afterScheme.substring(pathStart) : '';
    return '${defanged.substring(0, schemeEnd + 3)}${authority.replaceAll('.', '[.]')}$rest';
  }
  return defanged.replaceAll('.', '[.]');
}

String redactUrlForLogging(String rawUrl) {
  try {
    final schemeEnd = rawUrl.indexOf('://');
    if (schemeEnd < 0) return '[unparseable-url]';
    final scheme = rawUrl.substring(0, schemeEnd).toLowerCase();
    final afterScheme = rawUrl.substring(schemeEnd + 3);
    final hashIdx = afterScheme.indexOf('#');
    final beforeHash =
        hashIdx >= 0 ? afterScheme.substring(0, hashIdx) : afterScheme;
    final delim = beforeHash.indexOf(RegExp(r'[/?]'));
    var authority = delim >= 0 ? beforeHash.substring(0, delim) : beforeHash;
    final rest = delim >= 0 ? beforeHash.substring(delim) : '/';
    if (authority.contains('@')) {
      final hostPart = authority.split('@').last;
      authority = '[REDACTED]@$hostPart';
    }
    final qIdx = rest.indexOf('?');
    final path = qIdx >= 0 ? rest.substring(0, qIdx) : rest;
    var query = '';
    if (qIdx >= 0 && qIdx + 1 < rest.length) {
      final rawQuery = rest.substring(qIdx + 1);
      final safeParts = rawQuery.split('&').map((pair) {
        final eq = pair.indexOf('=');
        if (eq < 0) return pair;
        final k = pair.substring(0, eq);
        final v = pair.substring(eq + 1);
        return sensitiveQueryKeys.contains(k.toLowerCase())
            ? '$k=[REDACTED]'
            : '$k=$v';
      });
      query = '?${safeParts.join('&')}';
    }
    return '$scheme://$authority$path$query';
  } catch (_) {
    return '[unparseable-url]';
  }
}

/// Validate and parse a user-submitted URL strictly via offline string analysis.
///
/// NEVER performs DNS resolution, HTTP requests, or redirect following.
ParsedUrlInfo validateAndParseUrl(String rawUrl) {
  final candidate = rawUrl.trim();
  if (candidate.isEmpty) {
    throw const UnsafeUrlException('URL cannot be empty.');
  }
  if (RegExp(r'\s').hasMatch(candidate)) {
    throw const UnsafeUrlException(
      'URL must not contain spaces or whitespace characters.',
    );
  }
  if (candidate.contains(r'\')) {
    throw const UnsafeUrlException(
      "URL contains a backslash ('\\'), which is invalid and commonly used for host spoofing.",
    );
  }

  final schemeMatch = _schemePrefixRe.firstMatch(candidate);
  if (schemeMatch == null) {
    throw const UnsafeUrlException(
      'URL must start with http:// or https:// so the scheme is unambiguous.',
    );
  }

  final scheme = schemeMatch.group(1)!.toLowerCase();
  if (!allowedUrlSchemes.contains(scheme)) {
    throw UnsafeUrlException(
      "Unsupported or unsafe URL scheme '$scheme:'. Only http:// and https:// URLs are allowed.",
    );
  }

  final afterScheme = candidate.substring(scheme.length + 1);
  if (!afterScheme.startsWith('//')) {
    throw const UnsafeUrlException(
      "URL must use the standard 'http://' or 'https://' format.",
    );
  }

  // Extract authority manually to preserve non-ASCII hostnames, userinfo, and raw ports safely.
  final withoutDoubleSlash = afterScheme.substring(2);
  final delimIdx = withoutDoubleSlash.indexOf(RegExp(r'[/?#]'));
  final authority = delimIdx >= 0
      ? withoutDoubleSlash.substring(0, delimIdx)
      : withoutDoubleSlash;
  final remainder = delimIdx >= 0 ? withoutDoubleSlash.substring(delimIdx) : '';

  if (authority.isEmpty) {
    throw const UnsafeUrlException('URL is missing a valid hostname.');
  }

  final hasUserinfo = authority.contains('@');
  final hostPort = hasUserinfo ? authority.split('@').last : authority;

  String hostname;
  int? port;
  if (hostPort.startsWith('[')) {
    final closeBracket = hostPort.indexOf(']');
    if (closeBracket < 0) {
      throw const UnsafeUrlException('Malformed IPv6 host syntax.');
    }
    hostname = hostPort.substring(0, closeBracket + 1).toLowerCase();
    final afterBracket = hostPort.substring(closeBracket + 1);
    if (afterBracket.isNotEmpty) {
      if (!afterBracket.startsWith(':')) {
        throw const UnsafeUrlException('Malformed IPv6 port syntax.');
      }
      final portStr = afterBracket.substring(1);
      port = int.tryParse(portStr);
      if (port == null || port < 1 || port > 65535) {
        throw const UnsafeUrlException(
          'URL port number must be between 1 and 65535.',
        );
      }
    }
  } else {
    final lastColon = hostPort.lastIndexOf(':');
    if (lastColon >= 0) {
      hostname = hostPort.substring(0, lastColon).toLowerCase();
      final portStr = hostPort.substring(lastColon + 1);
      if (portStr.isEmpty) {
        port = null;
      } else {
        port = int.tryParse(portStr);
        if (port == null || port < 1 || port > 65535) {
          throw const UnsafeUrlException(
            'URL port number must be between 1 and 65535.',
          );
        }
      }
    } else {
      hostname = hostPort.toLowerCase();
    }
  }

  if (hostname.isEmpty) {
    throw const UnsafeUrlException('URL is missing a valid hostname.');
  }

  final hashIdx = remainder.indexOf('#');
  final hasFragment = hashIdx >= 0;
  final beforeHash = hashIdx >= 0 ? remainder.substring(0, hashIdx) : remainder;
  final fragment = hashIdx >= 0 ? remainder.substring(hashIdx) : '';

  final qIdx = beforeHash.indexOf('?');
  final rawPath = qIdx >= 0 ? beforeHash.substring(0, qIdx) : beforeHash;
  final path = rawPath.isEmpty ? '/' : rawPath;
  final query = qIdx >= 0 ? beforeHash.substring(qIdx + 1) : '';
  final queryParamCount = query.isEmpty
      ? 0
      : query.split('&').where((p) => p.isNotEmpty).length;

  final bareHost = hostname.replaceAll(RegExp(r'^\[|\]$'), '');
  final stdIpv4 = _parseStandardIpv4(bareHost);
  final obfIpv4 = stdIpv4 == null ? _parseObfuscatedIpv4(bareHost) : null;
  final isIpv6 = _isIpv6Literal(bareHost);
  final isIpLiteral = stdIpv4 != null || obfIpv4 != null || isIpv6;
  final isObfuscatedIp = obfIpv4 != null;

  final lowerTrimmedHost = bareHost.replaceAll(RegExp(r'\.+$'), '');
  var isPrivateOrReserved = internalHostnames.contains(lowerTrimmedHost) ||
      internalSuffixes.any(lowerTrimmedHost.endsWith);
  if (!isPrivateOrReserved) {
    if (stdIpv4 != null) {
      isPrivateOrReserved = _isPrivateOrReservedIpv4(stdIpv4);
    } else if (obfIpv4 != null) {
      isPrivateOrReserved = _isPrivateOrReservedIpv4(obfIpv4);
    } else if (isIpv6) {
      isPrivateOrReserved = _isPrivateIpv6(bareHost);
    }
  }

  final isPunycode = hostname.contains('xn--');
  final hasNonAsciiHost = hostname.codeUnits.any((c) => c > 127);
  final subdomainDepth = _countSubdomainDepth(bareHost, isIpLiteral);

  final normalizedUrl =
      '$scheme://$authority$path${query.isNotEmpty ? '?$query' : ''}$fragment';

  return ParsedUrlInfo(
    normalizedUrl: normalizedUrl,
    defangedUrl: defangUrl(normalizedUrl),
    redactedForLog: redactUrlForLogging(normalizedUrl),
    scheme: scheme,
    hostname: bareHost,
    port: port,
    path: path,
    query: query,
    queryParamCount: queryParamCount,
    hasFragment: hasFragment,
    hasUserinfo: hasUserinfo,
    isHttps: scheme == 'https',
    isIpLiteral: isIpLiteral,
    isObfuscatedIp: isObfuscatedIp,
    isPrivateOrReserved: isPrivateOrReserved,
    isPunycode: isPunycode,
    hasNonAsciiHost: hasNonAsciiHost,
    subdomainDepth: subdomainDepth,
  );
}
