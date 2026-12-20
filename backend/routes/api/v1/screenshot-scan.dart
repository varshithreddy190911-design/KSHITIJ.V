import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:kshitij_v_backend/models/crowdshield_models.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/models/screenshot_models.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:kshitij_v_backend/services/screenshot/screenshot_validator.dart';

const _logger = SafeLogger('kshitijv.screenshot');

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.post) {
    return methodNotAllowed(['POST']);
  }

  final container = context.read<AppContainer>();
  final s = container.settings;
  final clientIp = extractClientIp(context);

  enforceRateLimit(
    container.screenshotLimiter,
    'ip:$clientIp',
    message:
        'Too many screenshot scan requests. Please wait before trying again.',
  );

  final multipart = await parseMultipartRequest(
    context.request,
    maxTotalBytes: s.maxScreenshotUploadBytes + 262144,
  );

  final consentRaw = (multipart.fields['consent'] ?? '').trim().toLowerCase();
  if (consentRaw != 'true' && consentRaw != '1') {
    throw const ValidationException(
      'Explicit consent is required before uploading and analyzing a screenshot.',
      errorCode: 'consent_required',
    );
  }

  final communityConsent =
      (multipart.fields['community_consent'] ?? '').trim().toLowerCase() ==
          'true';
  final language = (multipart.fields['language'] ?? 'en').trim().toLowerCase();

  String? contributorUserId;
  if (communityConsent) {
    final token = extractBearerToken(context.request);
    if (token == null) {
      throw const UnauthorizedException(
        'Sign in with a valid KSHITIJ.V session before contributing to CrowdShield.',
      );
    }
    final user = await container.authVerifier.verifyBearerToken(token);
    contributorUserId = user.userId;
    enforceRateLimit(
      container.crowdShieldWriteLimiter,
      'user:$contributorUserId',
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
  }

  final file = multipart.files['file'];
  if (file == null) {
    throw const ValidationException(
      'Screenshot file field ("file") is required.',
      errorCode: 'missing_file',
    );
  }

  final ScreenshotMetadata metadata;
  try {
    metadata = validateScreenshotBytes(
      file.bytes,
      filename: file.filename,
      declaredContentType: file.contentType,
      maxBytes: s.maxScreenshotUploadBytes,
      maxDimension: s.maxScreenshotDimension,
      maxPixels: s.maxScreenshotPixels,
    );
  } on ScreenshotTooLargeException catch (exc) {
    throw PayloadTooLargeException(exc.message);
  } on InvalidScreenshotException catch (exc) {
    throw BadRequestException(exc.message, errorCode: 'invalid_screenshot');
  }

  // Run local OCR strictly via stdin/stdout (zero disk persistence).
  final ocr = await container.ocrProvider.extractText(
    file.bytes,
    language: language.isEmpty ? 'en' : language,
  );

  // Immediately clear raw image buffer reference after OCR completes.
  file.bytes.fillRange(0, file.bytes.length, 0);

  ScanResponse? analysis;
  CrowdShieldContributionResult? contribution;
  if (ocr.ocrSucceeded && ocr.extractedText.trim().isNotEmpty) {
    analysis = container.messageAnalyzer.analyze(
      ScanRequest(
        message: ocr.extractedText,
        language: language.isEmpty ? 'en' : language,
        consent: true,
      ),
    );
    final csMatch = await container.crowdShieldService.matchReadOnly(
      message: ocr.extractedText,
      analysis: analysis,
      failOpen: true,
    );
    analysis = analysis.copyWith(crowdShield: csMatch);

    if (communityConsent && contributorUserId != null) {
      try {
        contribution = await container.crowdShieldService.contribute(
          userId: contributorUserId,
          message: ocr.extractedText,
          analysis: analysis,
          sourceType: 'screenshot_ocr',
          communityConsent: true,
        );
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
      } on CrowdShieldRepositoryError catch (exc) {
        throw ValidationException(
          exc.message,
          errorCode: 'crowdshield_contribution_failed',
        );
      }
    }
  }

  // Log ONLY non-sensitive metadata — NEVER log extracted text or filenames!
  _logger.info('screenshot_scan_completed', {
    'format': metadata.format,
    'size_bytes': metadata.sizeBytes,
    'ocr_ok': ocr.ocrSucceeded,
    'risk_level': analysis?.riskLevel ?? 'NONE',
    'contributed': contribution != null,
  });

  final response = ScreenshotScanResponse(
    screenshot: metadata,
    ocr: ocr,
    analysis: analysis,
    crowdShieldContribution: contribution,
  );
  return Response.json(body: response.toJson());
}
