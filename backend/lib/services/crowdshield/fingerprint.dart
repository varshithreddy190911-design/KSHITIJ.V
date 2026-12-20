import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:unorm_dart/unorm_dart.dart' as unorm;

final RegExp _zeroWidthRe = RegExp(
  r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]',
);
final RegExp _whitespaceRe = RegExp(r'\s+');
final RegExp _outerTrimRe = RegExp(
  r'''^[\s.,!?;:"'`\-]+|[\s.,!?;:"'`\-]+$''',
);

/// Produce a deterministic canonical form for exact-duplicate HMAC fingerprinting.
///
/// Preserves wording, URLs, phones, amounts, and names so only genuinely identical
/// messages (differing in case, Unicode form, invisible chars, or whitespace)
/// share an exact fingerprint.
String canonicalizeExactText(String text) {
  var normalized = unorm.nfkc(text);
  normalized = normalized.replaceAll(_zeroWidthRe, '');
  final buf = StringBuffer();
  for (final code in normalized.runes) {
    // Replace non-whitespace C0/C1 control chars with space.
    final isControl = (code < 0x20 || (code >= 0x7F && code <= 0x9F));
    final isWs = code == 0x20 || code == 0x09 || code == 0x0A || code == 0x0D;
    if (isControl && !isWs) {
      buf.write(' ');
    } else {
      buf.writeCharCode(code);
    }
  }
  final collapsed =
      buf.toString().replaceAll(_whitespaceRe, ' ').trim().toLowerCase();
  return collapsed.replaceAll(_outerTrimRe, '');
}

void _validateSecretAndVersion(String secret, int keyVersion) {
  if (secret.trim().length < 32) {
    throw ArgumentError('HMAC secret must be at least 32 characters.');
  }
  if (keyVersion < 1) {
    throw ArgumentError('HMAC keyVersion must be >= 1.');
  }
}

/// Domain-separated keyed HMAC-SHA256 hex digest (64 lowercase hex chars).
String computeExactFingerprint(
  String canonicalText, {
  required String secret,
  required int keyVersion,
}) {
  _validateSecretAndVersion(secret, keyVersion);
  final hmac = Hmac(sha256, utf8.encode(secret));
  final payload = utf8.encode('exact:v$keyVersion:$canonicalText');
  return hmac.convert(payload).toString();
}

/// Opaque keyed HMAC-SHA256 digest of PII-scrubbed structural content.
/// Never stores readable raw or scrubbed text.
String computeTemplateHmac(
  String scrubbedContent, {
  required String secret,
  required int keyVersion,
}) {
  _validateSecretAndVersion(secret, keyVersion);
  final hmac = Hmac(sha256, utf8.encode(secret));
  final payload = utf8.encode('tpl:v$keyVersion:$scrubbedContent');
  return hmac.convert(payload).toString();
}

/// Compact opaque keyed HMAC digest for a similarity word or char 4-gram feature.
/// Example: `w:4a8f91c0d2e3b4f5` or `g:71c9...`.
String computeFeatureHmac(
  String prefix,
  String feature, {
  required String secret,
  required int keyVersion,
}) {
  _validateSecretAndVersion(secret, keyVersion);
  final hmac = Hmac(sha256, utf8.encode(secret));
  final payload = utf8.encode('feat:$prefix:v$keyVersion:$feature');
  final hex = hmac.convert(payload).toString();
  return '$prefix:${hex.substring(0, 16)}';
}

/// Constant-time string comparison to avoid timing side channels on digests.
bool digestsEqual(String a, String b) {
  final aBytes = utf8.encode(a);
  final bBytes = utf8.encode(b);
  if (aBytes.length != bBytes.length) return false;
  var diff = 0;
  for (var i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff == 0;
}
