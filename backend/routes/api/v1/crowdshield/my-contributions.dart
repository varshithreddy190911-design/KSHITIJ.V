import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.delete) {
    return methodNotAllowed(['DELETE']);
  }

  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to delete your contributions.',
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

  try {
    final res = await container.crowdShieldService
        .deleteMyContributions(userId: user.userId);
    return Response.json(body: res.toJson());
  } on CrowdShieldNotConfiguredError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_not_configured',
    );
  } on CrowdShieldUnavailableError catch (exc) {
    throw ServiceUnavailableException(
      exc.message,
      errorCode: 'crowdshield_unavailable',
    );
  }
}
