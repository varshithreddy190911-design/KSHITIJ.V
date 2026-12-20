import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:uuid/uuid.dart';

/// Verified Supabase user identity extracted strictly from a valid JWT.
class AuthenticatedUser {
  const AuthenticatedUser({required this.userId, this.accessToken});

  final String userId;
  final String? accessToken;
}

/// Pluggable JWT verification interface (allows offline fakes in tests).
abstract interface class SupabaseAuthVerifier {
  Future<AuthenticatedUser> verifyBearerToken(String token);
}

/// Server-side Supabase JWT verifier via `GET {SUPABASE_URL}/auth/v1/user`.
///
/// Security guarantees:
/// - Uses `SUPABASE_PUBLISHABLE_KEY` (least-privilege), NEVER service_role.
/// - Disables HTTP redirects and enforces a strict timeout.
/// - Never logs raw bearer tokens, emails, or upstream response bodies.
class HttpSupabaseAuthVerifier implements SupabaseAuthVerifier {
  HttpSupabaseAuthVerifier(
    this._settings, {
    http.Client? httpClient,
  }) : _client = httpClient;

  static const _logger = SafeLogger('kshitijv.auth');
  static final _whitespaceRe = RegExp(r'\s');

  final AppSettings _settings;
  final http.Client? _client;

  @override
  Future<AuthenticatedUser> verifyBearerToken(String token) async {
    final cleaned = token.trim();
    if (cleaned.isEmpty ||
        cleaned.length > 8192 ||
        _whitespaceRe.hasMatch(cleaned)) {
      throw const UnauthorizedException(
        'Invalid authorization token format.',
        errorCode: 'invalid_token',
      );
    }

    if (!_settings.hasSupabaseAuthConfig) {
      throw const ServiceUnavailableException(
        'Authentication verification is not configured on this server.',
        errorCode: 'auth_not_configured',
      );
    }

    final baseUrl = _settings.supabaseUrl!.trim().replaceAll(RegExp(r'/+$'), '');
    final pubKey = _settings.supabasePublishableKey!.trim();
    final uri = Uri.parse('$baseUrl/auth/v1/user');

    final client = _client ?? http.Client();
    final ownsClient = _client == null;
    try {
      final req = http.Request('GET', uri)
        ..followRedirects = false
        ..headers['apikey'] = pubKey
        ..headers['Authorization'] = 'Bearer $cleaned'
        ..headers['Accept'] = 'application/json';

      final streamed = await client.send(req).timeout(
            Duration(seconds: _settings.crowdShieldTimeoutSeconds),
          );
      final resp = await http.Response.fromStream(streamed);

      if (resp.statusCode == 401 || resp.statusCode == 403) {
        throw const UnauthorizedException(
          'Invalid or expired session token.',
          errorCode: 'invalid_token',
        );
      }
      if (resp.statusCode != 200) {
        _logger.warn('auth_unexpected_status', {'status': resp.statusCode});
        throw const ServiceUnavailableException(
          'Authentication service returned an unexpected error.',
          errorCode: 'auth_unavailable',
        );
      }

      final Object? decoded = jsonDecode(resp.body);
      if (decoded is! Map<String, dynamic>) {
        throw const UnauthorizedException(
          'Authentication response missing valid user identity.',
          errorCode: 'invalid_token',
        );
      }
      final rawId = decoded['id'];
      if (rawId is! String || !Uuid.isValidUUID(fromString: rawId)) {
        throw const UnauthorizedException(
          'Authentication response contained an invalid user identity.',
          errorCode: 'invalid_token',
        );
      }

      return AuthenticatedUser(userId: rawId, accessToken: cleaned);
    } on ApiException {
      rethrow;
    } on TimeoutException {
      _logger.warn('auth_timeout');
      throw const ServiceUnavailableException(
        'Authentication service timed out.',
        errorCode: 'auth_unavailable',
      );
    } on SocketException {
      _logger.warn('auth_network_error');
      throw const ServiceUnavailableException(
        'Could not reach authentication service.',
        errorCode: 'auth_unavailable',
      );
    } on FormatException {
      throw const UnauthorizedException(
        'Authentication response could not be parsed.',
        errorCode: 'invalid_token',
      );
    } finally {
      if (ownsClient) client.close();
    }
  }
}
