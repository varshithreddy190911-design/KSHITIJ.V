import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/security/rate_limiter.dart';

/// Produce a consistent JSON error response from an [ApiException].
Response errorResponse(ApiException exc) {
  return Response.json(
    statusCode: exc.statusCode,
    headers: exc.headers,
    body: <String, Object?>{
      'error': exc.errorCode,
      'message': exc.message,
      if (exc.details != null) 'details': exc.details,
    },
  );
}

/// Extract a best-effort client identifier for in-memory rate limiting.
String extractClientIp(RequestContext context) {
  final forwarded = context.request.headers['x-forwarded-for'];
  if (forwarded != null && forwarded.trim().isNotEmpty) {
    return forwarded.split(',').first.trim();
  }
  final realIp = context.request.headers['x-real-ip'];
  if (realIp != null && realIp.trim().isNotEmpty) {
    return realIp.trim();
  }
  return 'local-client';
}

/// Enforce a sliding-window rate limiter or throw [RateLimitException].
void enforceRateLimit(
  SlidingWindowRateLimiter limiter,
  String key, {
  required String message,
}) {
  final decision = limiter.allow(key);
  if (!decision.allowed) {
    throw RateLimitException(
      message,
      retryAfterSeconds: decision.retryAfterSeconds,
    );
  }
}

/// Safely read a bounded JSON object body (prevents unbounded memory usage).
Future<Map<String, dynamic>> readJsonObject(
  Request request, {
  required int maxBytes,
}) async {
  final bytes = await readBoundedBytes(request, maxBytes: maxBytes);
  if (bytes.isEmpty) {
    throw const ValidationException('Request body cannot be empty.');
  }
  final Object? decoded;
  try {
    decoded = jsonDecode(utf8.decode(bytes));
  } on FormatException {
    throw const BadRequestException(
      'Malformed JSON request body.',
      errorCode: 'invalid_json',
    );
  }
  if (decoded is! Map<String, dynamic>) {
    throw const ValidationException('Request body must be a JSON object.');
  }
  return decoded;
}

/// Read at most `maxBytes` bytes from a request stream before throwing 413.
Future<Uint8List> readBoundedBytes(
  Request request, {
  required int maxBytes,
}) async {
  final builder = BytesBuilder(copy: false);
  await for (final chunk in request.bytes()) {
    if (builder.length + chunk.length > maxBytes) {
      throw PayloadTooLargeException(
        'Request body exceeds the $maxBytes byte limit.',
      );
    }
    builder.add(chunk);
  }
  return builder.takeBytes();
}

/// Extract optional Bearer token from the Authorization header.
String? extractBearerToken(Request request) {
  final header = request.headers['authorization'];
  if (header == null) return null;
  final parts = header.trim().split(RegExp(r'\s+'));
  if (parts.length != 2 ||
      parts[0].toLowerCase() != 'bearer' ||
      parts[1].trim().isEmpty) {
    throw const UnauthorizedException(
      "Authorization header must use 'Bearer <token>' format.",
      errorCode: 'invalid_authorization_header',
    );
  }
  return parts[1].trim();
}

/// Parsed multipart form-data fields and uploaded files kept strictly in memory.
class ParsedMultipart {
  ParsedMultipart({required this.fields, required this.files});

  final Map<String, String> fields;
  final Map<String, MultipartFile> files;
}

class MultipartFile {
  MultipartFile({
    required this.name,
    required this.filename,
    required this.contentType,
    required this.bytes,
  });

  final String name;
  final String? filename;
  final String? contentType;
  final Uint8List bytes;
}

/// Minimal RFC 7578 multipart/form-data parser operating strictly in memory.
/// Rejects oversized uploads before persisting anything to disk.
Future<ParsedMultipart> parseMultipartRequest(
  Request request, {
  required int maxTotalBytes,
}) async {
  final contentTypeHeader = request.headers['content-type'] ?? '';
  if (!contentTypeHeader.toLowerCase().contains('multipart/form-data')) {
    throw const ValidationException(
      'Expected multipart/form-data request.',
      errorCode: 'invalid_content_type',
    );
  }

  final boundaryMatch = RegExp(
    r'boundary=(?:"([^"]+)"|([^;\s]+))',
    caseSensitive: false,
  ).firstMatch(contentTypeHeader);
  if (boundaryMatch == null) {
    throw const ValidationException(
      'Multipart boundary is missing.',
      errorCode: 'missing_boundary',
    );
  }
  final boundary = boundaryMatch.group(1) ?? boundaryMatch.group(2)!;
  final delimiter = latin1.encode('--$boundary');

  final body = await readBoundedBytes(request, maxBytes: maxTotalBytes);
  final fields = <String, String>{};
  final files = <String, MultipartFile>{};

  final indices = _findAllOccurrences(body, delimiter);
  for (var i = 0; i < indices.length - 1; i++) {
    var partStart = indices[i] + delimiter.length;
    final partEnd = indices[i + 1];

    // Check end delimiter '--'
    if (partStart + 2 <= body.length &&
        body[partStart] == 0x2d &&
        body[partStart + 1] == 0x2d) {
      break;
    }

    // Skip leading CRLF or LF
    if (partStart + 1 < body.length &&
        body[partStart] == 0x0d &&
        body[partStart + 1] == 0x0a) {
      partStart += 2;
    } else if (partStart < body.length && body[partStart] == 0x0a) {
      partStart += 1;
    }

    // Trim trailing CRLF or LF before next boundary
    var trimmedEnd = partEnd;
    if (trimmedEnd - 2 >= partStart &&
        body[trimmedEnd - 2] == 0x0d &&
        body[trimmedEnd - 1] == 0x0a) {
      trimmedEnd -= 2;
    } else if (trimmedEnd - 1 >= partStart && body[trimmedEnd - 1] == 0x0a) {
      trimmedEnd -= 1;
    }
    if (partStart >= trimmedEnd) continue;

    final partBytes = Uint8List.sublistView(body, partStart, trimmedEnd);
    final headerSplit = _indexOfSequence(partBytes, const [0x0d, 0x0a, 0x0d, 0x0a]);
    var sepLen = 4;
    var splitIdx = headerSplit;
    if (splitIdx < 0) {
      splitIdx = _indexOfSequence(partBytes, const [0x0a, 0x0a]);
      sepLen = 2;
    }
    if (splitIdx < 0) continue;

    final rawHeaders = utf8.decode(
      Uint8List.sublistView(partBytes, 0, splitIdx),
      allowMalformed: true,
    );
    final contentBytes = Uint8List.fromList(
      Uint8List.sublistView(partBytes, splitIdx + sepLen),
    );

    final headers = <String, String>{};
    for (final line in rawHeaders.split(RegExp(r'\r?\n'))) {
      final colon = line.indexOf(':');
      if (colon > 0) {
        headers[line.substring(0, colon).trim().toLowerCase()] =
            line.substring(colon + 1).trim();
      }
    }

    final disposition = headers['content-disposition'] ?? '';
    final nameMatch = RegExp(r'name="([^"]+)"').firstMatch(disposition);
    if (nameMatch == null) continue;
    final name = nameMatch.group(1)!;
    final filenameMatch = RegExp(r'filename="([^"]*)"').firstMatch(disposition);

    if (filenameMatch != null) {
      files[name] = MultipartFile(
        name: name,
        filename: filenameMatch.group(1),
        contentType: headers['content-type'],
        bytes: contentBytes,
      );
    } else {
      fields[name] = utf8.decode(contentBytes, allowMalformed: true);
    }
  }

  return ParsedMultipart(fields: fields, files: files);
}

List<int> _findAllOccurrences(Uint8List haystack, List<int> needle) {
  final result = <int>[];
  var offset = 0;
  while (offset <= haystack.length - needle.length) {
    final idx = _indexOfSequence(haystack, needle, start: offset);
    if (idx < 0) break;
    result.add(idx);
    offset = idx + needle.length;
  }
  return result;
}

int _indexOfSequence(Uint8List haystack, List<int> needle, {int start = 0}) {
  final maxStart = haystack.length - needle.length;
  for (var i = start; i <= maxStart; i++) {
    var matched = true;
    for (var j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

/// Return a `Response` enforcing that the HTTP method matches [allowed].
Response methodNotAllowed(List<String> allowed) {
  return Response.json(
    statusCode: 405,
    headers: {'Allow': allowed.join(', ')},
    body: {
      'error': 'method_not_allowed',
      'message': 'Allowed methods: ${allowed.join(', ')}.',
    },
  );
}
