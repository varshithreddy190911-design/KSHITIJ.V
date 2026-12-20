import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.get) {
    return methodNotAllowed(['GET']);
  }

  final container = context.read<AppContainer>();
  final clientIp = extractClientIp(context);
  enforceRateLimit(
    container.crowdShieldReadLimiter,
    'ip:$clientIp',
    message: 'Too many CrowdShield requests. Please wait before trying again.',
  );

  final qp = context.request.uri.queryParameters;
  final limit = (int.tryParse(qp['limit'] ?? '') ?? 20).clamp(1, 50);
  final offsetRaw = int.tryParse(qp['offset'] ?? '') ?? 0;
  final offset = offsetRaw < 0 ? 0 : offsetRaw;

  try {
    final res = await container.crowdShieldService.listPublicClusters(
      limit: limit,
      offset: offset,
    );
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
