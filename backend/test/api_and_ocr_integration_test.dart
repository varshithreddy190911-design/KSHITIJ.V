import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_frog/dart_frog.dart';
import 'package:image/image.dart' as img;
import 'package:kshitij_v_backend/auth/supabase_auth_verifier.dart';
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';
import 'package:kshitij_v_backend/models/url_models.dart';
import 'package:kshitij_v_backend/security/rate_limiter.dart';
import 'package:kshitij_v_backend/services/analysis/message_analyzer.dart';
import 'package:kshitij_v_backend/services/screenshot/ocr_service.dart';
import 'package:kshitij_v_backend/services/screenshot/screenshot_validator.dart';
import 'package:kshitij_v_backend/services/url_intel/url_intel_service.dart';
import 'package:kshitij_v_backend/services/url_intel/url_validator.dart';
import 'package:test/test.dart';

void main() {
  group('API contracts, validation & real OCR integration', () {
    test('AppSettings rejects wildcard CORS in production', () {
      expect(
        () => AppSettings(environment: 'production', corsOrigins: '*').corsOriginList,
        returnsNormally,
      );
      final list = const AppSettings(
        environment: 'production',
        corsOrigins: '*,https://kshitijv.app',
      ).corsOriginList;
      expect(list, equals(['https://kshitijv.app']));
    });

    test('UrlCheckRequest rejects control characters and missing consent', () {
      expect(
        () => UrlCheckRequest.fromJson({'url': 'https://a.com\r\nX-Inject: 1', 'consent': true}),
        throwsFormatException,
      );
      expect(
        () => UrlCheckRequest.fromJson({'url': 'https://a.com', 'consent': false}),
        throwsFormatException,
      );
    });

    test('UrlIntelService skips external lookups for private targets even with consent', () async {
      const settings = AppSettings(
        urlIntelEnabled: true,
        googleSafeBrowsingApiKey: 'dummy-key',
        virusTotalApiKey: 'dummy-key',
      );
      const svc = UrlIntelService(settings);
      final out = await svc.analyze(
        const UrlCheckRequest(
          url: 'http://169.254.169.254/latest/meta-data/',
          consent: true,
          externalLookupConsent: true,
        ),
      );
      expect(out.response.analysisMode, equals('heuristic_only'));
      expect(
        out.response.threatIntelligence.every((t) => t.status == 'skipped_private_target'),
        isTrue,
      );
    });

    test('extractBearerToken rejects malformed headers', () {
      final badReq = Request.get(
        Uri.parse('http://localhost/api/v1/history'),
        headers: {'authorization': 'Basic abc123'},
      );
      expect(() => extractBearerToken(badReq), throwsA(isA<UnauthorizedException>()));

      final goodReq = Request.get(
        Uri.parse('http://localhost/api/v1/history'),
        headers: {'authorization': 'Bearer tok_12345'},
      );
      expect(extractBearerToken(goodReq), equals('tok_12345'));
    });

    test('HttpSupabaseAuthVerifier rejects whitespace/empty tokens without network', () async {
      final verifier = HttpSupabaseAuthVerifier(const AppSettings());
      expect(
        () => verifier.verifyBearerToken('bad token'),
        throwsA(isA<UnauthorizedException>()),
      );
      expect(
        () => verifier.verifyBearerToken('   '),
        throwsA(isA<UnauthorizedException>()),
      );
    });

    test('Real local Tesseract OCR extracts scam text strictly in memory', () async {
      final ocrProvider = TesseractOcrProvider();
      if (!ocrProvider.isAvailable()) {
        markTestSkipped('Tesseract OCR binary not installed on this machine.');
        return;
      }

      final canvas = img.Image(width: 680, height: 140);
      img.fill(canvas, color: img.ColorRgb8(255, 255, 255));
      img.drawString(
        canvas,
        'URGENT: Share OTP now to unlock KYC',
        font: img.arial24,
        x: 24,
        y: 52,
        color: img.ColorRgb8(0, 0, 0),
      );
      final pngBytes = Uint8List.fromList(img.encodePng(canvas));

      final meta = validateScreenshotBytes(
        pngBytes,
        filename: 'scam_shot.png',
        declaredContentType: 'image/png',
        maxBytes: 5 * 1024 * 1024,
        maxDimension: 6000,
        maxPixels: 20000000,
      );
      expect(meta.format, equals('PNG'));

      final ocr = await ocrProvider.extractText(pngBytes, language: 'en');
      expect(ocr.ocrSucceeded, isTrue);
      expect(ocr.engine, equals('local_tesseract_stdin'));
      expect(ocr.extractedText.toUpperCase(), contains('OTP'));
      expect(ocr.extractedText.toUpperCase(), contains('KYC'));

      final analysis = const MockRuleMessageAnalyzer().analyze(
        ScanRequest(message: ocr.extractedText, consent: true),
      );
      expect(analysis.riskScore, greaterThanOrEqualTo(50));
      expect(analysis.riskLevel, anyOf('HIGH', 'CRITICAL'));
    });

    test('readJsonObject rejects oversized payloads with 413', () async {
      final huge = jsonEncode({'message': 'x' * 4096, 'consent': true});
      final req = Request.post(
        Uri.parse('http://localhost/api/v1/scan'),
        body: huge,
        headers: {'content-type': 'application/json'},
      );
      expect(
        () => readJsonObject(req, maxBytes: 1024),
        throwsA(isA<PayloadTooLargeException>()),
      );
    });

    test('parseMultipartRequest parses field and file bytes strictly in memory', () async {
      const boundary = '----KshitijTestBoundary';
      final body = '--$boundary\r\n'
          'Content-Disposition: form-data; name="consent"\r\n\r\n'
          'true\r\n'
          '--$boundary\r\n'
          'Content-Disposition: form-data; name="file"; filename="test.png"\r\n'
          'Content-Type: image/png\r\n\r\n'
          'PNGDATA\r\n'
          '--$boundary--\r\n';
      final req = Request.post(
        Uri.parse('http://localhost/api/v1/screenshot-scan'),
        body: body,
        headers: {'content-type': 'multipart/form-data; boundary=$boundary'},
      );
      final parsed = await parseMultipartRequest(req, maxTotalBytes: 65536);
      expect(parsed.fields['consent'], equals('true'));
      expect(parsed.files['file']?.filename, equals('test.png'));
      expect(utf8.decode(parsed.files['file']!.bytes), equals('PNGDATA'));
    });

    test('enforceRateLimit throws RateLimitException with Retry-After', () {
      final limiter = SlidingWindowRateLimiter(maxRequests: 1, windowSeconds: 30);
      enforceRateLimit(limiter, 'ip:t', message: 'slow down');
      expect(
        () => enforceRateLimit(limiter, 'ip:t', message: 'slow down'),
        throwsA(isA<RateLimitException>().having(
          (e) => e.headers['Retry-After'],
          'Retry-After header',
          isNotNull,
        )),
      );
    });

    test('validateAndParseUrl handles IPv6 loopback and standard ports', () {
      final info = validateAndParseUrl('https://[::1]:8443/secret');
      expect(info.isIpLiteral, isTrue);
      expect(info.isPrivateOrReserved, isTrue);
      expect(info.port, equals(8443));
    });
  });
}
