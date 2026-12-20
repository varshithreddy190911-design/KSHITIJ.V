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
  final clientIp = extractClientIp(context);
  enforceRateLimit(
    container.crowdShieldReadLimiter,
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

  final analysis = container.messageAnalyzer.analyze(
    ScanRequest(message: message, consent: true),
  );
  try {
    final result = await container.crowdShieldService.matchReadOnly(
      message: message,
      analysis: analysis,
      failOpen: false,
    );
    return Response.json(body: result.toJson());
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
