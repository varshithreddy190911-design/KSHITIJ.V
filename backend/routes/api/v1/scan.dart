import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';

const _logger = SafeLogger('kshitijv.scan');

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.post) {
    return methodNotAllowed(['POST']);
  }

  final container = context.read<AppContainer>();
  final clientIp = extractClientIp(context);
  enforceRateLimit(
    container.scanLimiter,
    'ip:$clientIp',
    message: 'Too many scan requests. Please wait before trying again.',
  );

  final body = await readJsonObject(
    context.request,
    maxBytes: container.settings.maxRequestSizeBytes,
  );

  final ScanRequest scanReq;
  try {
    scanReq = ScanRequest.fromJson(
      body,
      maxLength: container.settings.maxScanMessageLength,
    );
  } on FormatException catch (exc) {
    throw ValidationException(exc.message);
  }

  if (container.settings.analysisProvider != 'mock') {
    throw const ServiceUnavailableException(
      'Configured AI provider is not yet available. Set ANALYSIS_PROVIDER=mock.',
      errorCode: 'provider_not_configured',
    );
  }

  var result = container.messageAnalyzer.analyze(scanReq);

  // Automatic read-only CrowdShield matching (fail-open; never stores or contributes).
  final csMatch = await container.crowdShieldService.matchReadOnly(
    message: scanReq.message,
    analysis: result,
    failOpen: true,
  );
  result = result.copyWith(crowdShield: csMatch);

  // Log ONLY non-sensitive metadata — NEVER log scanReq.message!
  _logger.info('scan_completed', {
    'mode': result.analysisMode,
    'provider': result.provider,
    'risk_level': result.riskLevel,
    'risk_score': result.riskScore,
    'crowdshield': csMatch.status,
  });

  return Response.json(body: result.toJson());
}
