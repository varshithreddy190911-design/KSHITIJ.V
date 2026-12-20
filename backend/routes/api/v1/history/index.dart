import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Future<Response> onRequest(RequestContext context) async {
  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to access scan history.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);

  if (context.request.method == HttpMethod.get) {
    final limit = (int.tryParse(
              context.request.uri.queryParameters['limit'] ?? '',
            ) ??
            50)
        .clamp(1, 100);
    final items = await container.userDataRepository.listScanHistory(
      accessToken: token,
      userId: user.userId,
      limit: limit,
    );
    return Response.json(body: {'items': items});
  }

  if (context.request.method == HttpMethod.post) {
    final body = await readJsonObject(
      context.request,
      maxBytes: container.settings.maxRequestSizeBytes,
    );
    if (body['consent'] != true) {
      throw const ValidationException(
        'Explicit consent is required before saving a scan to history.',
        errorCode: 'consent_required',
      );
    }
    final created = await container.userDataRepository.createScanHistory(
      accessToken: token,
      userId: user.userId,
      scanInput: body['scan_input']?.toString() ?? '[Redacted — metadata only]',
      messageType: body['message_type']?.toString() ?? 'auto',
      language: body['language']?.toString() ?? 'en',
      riskScore: (body['risk_score'] as num?)?.toInt() ?? 0,
      riskLevel: body['risk_level']?.toString() ?? 'INCONCLUSIVE',
      riskLabel: body['risk_label']?.toString() ?? 'Unknown',
      summary: body['summary']?.toString() ?? '',
      detectedIndicators: body['detected_indicators'] as List<dynamic>? ?? const [],
      scamDnaResults: body['scam_dna_results'] as List<dynamic>? ?? const [],
      evidence: body['evidence'] as List<dynamic>? ?? const [],
      missingVerification:
          body['missing_verification'] as List<dynamic>? ?? const [],
      recommendedActions:
          body['recommended_actions'] as List<dynamic>? ?? const [],
      limitations: body['limitations'] as List<dynamic>? ?? const [],
      confidence: body['confidence']?.toString() ?? 'LOW',
      promptInjectionDetected: body['prompt_injection_detected'] == true,
      analysisMode: body['analysis_mode']?.toString() ?? 'mock',
      provider: body['provider']?.toString() ?? 'mock_rule_engine',
    );
    return Response.json(statusCode: 201, body: created);
  }

  if (context.request.method == HttpMethod.delete) {
    final deleted = await container.userDataRepository.clearScanHistory(
      accessToken: token,
      userId: user.userId,
    );
    return Response.json(body: {'deleted_count': deleted});
  }

  return methodNotAllowed(['GET', 'POST', 'DELETE']);
}
