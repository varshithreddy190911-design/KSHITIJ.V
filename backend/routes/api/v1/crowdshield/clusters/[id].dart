import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:uuid/uuid.dart';

Future<Response> onRequest(RequestContext context, String id) async {
  if (context.request.method != HttpMethod.get) {
    return methodNotAllowed(['GET']);
  }

  if (!Uuid.isValidUUID(fromString: id)) {
    throw const BadRequestException(
      'Invalid cluster ID format.',
      errorCode: 'invalid_cluster_id',
    );
  }

  final container = context.read<AppContainer>();
  final clientIp = extractClientIp(context);
  enforceRateLimit(
    container.crowdShieldReadLimiter,
    'ip:$clientIp',
    message: 'Too many CrowdShield requests. Please wait before trying again.',
  );

  try {
    final detail = await container.crowdShieldService.getPublicClusterDetail(id);
    if (detail == null) {
      throw const NotFoundException(
        'Community pattern not found or has not met the corroboration threshold (>= 2 distinct users).',
        errorCode: 'cluster_not_found',
      );
    }
    return Response.json(body: detail.toJson());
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
