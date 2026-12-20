import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.post) {
    return methodNotAllowed(['POST']);
  }

  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to contribute to CrowdShield.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);
  final clientIp = extractClientIp(context);

  enforceRateLimit(
    container.crowdShieldWriteLimiter,
    'user:${user.userId}',
    message: 'Too many CrowdShield requests. Please wait before trying again.',
  );
  enforceRateLimit(
    container.crowdShieldWriteLimiter,
    'ip:$clientIp',
    message: 'Too many CrowdShield requests. Please wait before trying again.',
  );

  if (!container.crowdShieldService.isReady) {
    throw const ServiceUnavailableException(
      'CrowdShield is disabled or not configured on this server.',
      errorCode: 'crowdshield_not_configured',
    );
  }

  final body = await readJsonObject(
    context.request,
    maxBytes: container.settings.maxRequestSizeBytes,
  );
  if (body['community_consent'] != true) {
    throw const ValidationException(
      'Explicit community contribution consent is required before sharing an anonymized pattern.',
      errorCode: 'consent_required',
    );
  }
  if (body['source_type'] != null && body['source_type'] != 'text_scan') {
    throw const ValidationException(
      "Only 'text_scan' is accepted here. Screenshot OCR contributions must use POST /api/v1/screenshot-scan with community_consent=true.",
      errorCode: 'invalid_source_type',
    );
  }

  final rawMsg = body['message'];
  if (rawMsg is! String || rawMsg.replaceAll('\x00', '').trim().isEmpty) {
    throw const ValidationException('Message cannot be empty.');
  }
  final message = rawMsg.replaceAll('\x00', '').trim();
  if (message.length > container.settings.maxScanMessageLength) {
    throw ValidationException(
      'Message exceeds ${container.settings.maxScanMessageLength} characters.',
    );
  }

  final language = (body['language'] as String?)?.trim().toLowerCase() ?? 'en';
  final analysis = container.messageAnalyzer.analyze(
    ScanRequest(
      message: message,
      language: language.isEmpty ? 'en' : language,
      consent: true,
    ),
  );

  try {
    final res = await container.crowdShieldService.contribute(
      userId: user.userId,
      message: message,
      analysis: analysis,
      sourceType: 'text_scan',
      communityConsent: true,
    );
    return Response.json(body: res.toJson());
  } on CrowdShieldNotConfiguredError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_not_configured',
    );
  } on CrowdShieldNotFoundError catch (exc) {
    throw NotFoundException(exc.message, errorCode: 'cluster_not_found');
  } on CrowdShieldConflictError catch (exc) {
    throw ConflictException(exc.message, errorCode: 'crowdshield_conflict');
  } on CrowdShieldInvalidOperationError catch (exc) {
    throw ValidationException(
      exc.message,
      errorCode: 'invalid_crowdshield_operation',
    );
  } on CrowdShieldUnavailableError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_unavailable',
    );
  }
}
