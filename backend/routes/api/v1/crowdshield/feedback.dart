import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:uuid/uuid.dart';

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.post) {
    return methodNotAllowed(['POST']);
  }

  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to submit Community Impact feedback.',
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

  final body = await readJsonObject(
    context.request,
    maxBytes: container.settings.maxRequestSizeBytes,
  );
  final clusterId = body['cluster_id'];
  if (clusterId is! String || !Uuid.isValidUUID(fromString: clusterId)) {
    throw const ValidationException('A valid cluster_id UUID is required.');
  }

  final wh = body['warning_helpful'] is bool
      ? body['warning_helpful'] as bool
      : null;
  final hrs = body['helped_recognize_scam'] is bool
      ? body['helped_recognize_scam'] as bool
      : null;
  final asa = body['avoided_suspicious_action'] is bool
      ? body['avoided_suspicious_action'] as bool
      : null;

  if (wh == null && hrs == null && asa == null) {
    throw const ValidationException(
      'Provide at least one feedback answer.',
      errorCode: 'empty_feedback',
    );
  }

  try {
    final res = await container.crowdShieldService.submitFeedback(
      userId: user.userId,
      clusterId: clusterId,
      warningHelpful: wh,
      helpedRecognizeScam: hrs,
      avoidedSuspiciousAction: asa,
    );
    return Response.json(body: res.toJson());
  } on CrowdShieldNotConfiguredError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_not_configured',
    );
  } on CrowdShieldNotFoundError catch (exc) {
    throw NotFoundException(exc.message, errorCode: 'cluster_not_found');
  } on CrowdShieldUnavailableError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_unavailable',
    );
  }
}
