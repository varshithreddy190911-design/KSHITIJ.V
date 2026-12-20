import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/models/url_models.dart';
import 'package:kshitij_v_backend/services/url_intel/url_heuristics.dart';
import 'package:kshitij_v_backend/services/url_intel/url_intel_service.dart';
import 'package:kshitij_v_backend/services/url_intel/url_validator.dart';
import 'package:test/test.dart';

void main() {
  group('URL validator & zero-fetch heuristics', () {
    test('rejects unsafe schemes and backslash host spoofing', () {
      for (final bad in [
        'javascript:alert(1)',
        'data:text/html,<h1>x</h1>',
        'file:///etc/passwd',
        'ftp://example.com/a',
        r'https://bank.com\@evil.example/login',
        'http:missing-slashes.com',
        'https://example.com:99999/',
      ]) {
        expect(
          () => validateAndParseUrl(bad),
          throwsA(isA<UnsafeUrlException>()),
          reason: 'Should reject unsafe URL: $bad',
        );
      }
    });

    test('detects SSRF private/loopback/cloud-metadata hosts', () {
      for (final target in [
        'http://127.0.0.1:8080/admin',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.5/',
        'http://localhost/internal',
        'http://[::1]/secret',
      ]) {
        final info = validateAndParseUrl(target);
        expect(info.isPrivateOrReserved, isTrue, reason: target);
      }
    });

    test('detects obfuscated decimal and hex IP literals', () {
      final dec = validateAndParseUrl('http://2130706433/login');
      expect(dec.isIpLiteral, isTrue);
      expect(dec.isObfuscatedIp, isTrue);
      expect(dec.isPrivateOrReserved, isTrue);

      final hex = validateAndParseUrl('http://0x7f000001/');
      expect(hex.isIpLiteral, isTrue);
      expect(hex.isObfuscatedIp, isTrue);
      expect(hex.isPrivateOrReserved, isTrue);
    });

    test('flags brand impersonation, high-risk TLD, shortener, and punycode', () {
      final phish = validateAndParseUrl(
        'https://sbi-kyc.verify.evil-portal.xyz/login?redirect=http://x.co',
      );
      final heur = analyzeUrlHeuristics(phish);
      final ids = heur.indicators.map((i) => i.id).toSet();
      expect(ids, contains('brand_impersonation_pattern'));
      expect(ids, contains('high_risk_tld'));
      expect(ids, contains('suspicious_path_keywords'));
      expect(ids, contains('open_redirect_parameter'));
      expect(heur.riskScore, greaterThanOrEqualTo(50));

      final puny = validateAndParseUrl('https://xn--pypal-4ve.com/');
      expect(puny.isPunycode, isTrue);
    });

    test('defangs URLs and redacts sensitive query parameters and userinfo', () {
      final info = validateAndParseUrl(
        'https://user:pass@sbi.co.in@evil.xyz/verify?token=SECRET123&safe=1',
      );
      expect(info.defangedUrl, startsWith('hxxps://'));
      expect(info.defangedUrl, contains('[.]'));
      expect(info.redactedForLog, contains('[REDACTED]@'));
      expect(info.redactedForLog, isNot(contains('SECRET123')));
      expect(info.redactedForLog, contains('safe=1'));
    });

    test('HTTPS clean domain never claims guaranteed safety & disables intel by default', () async {
      const svc = UrlIntelService(AppSettings(urlIntelEnabled: false));
      final out = await svc.analyze(
        const UrlCheckRequest(url: 'https://example.org', consent: true),
      );
      expect(out.response.analysisMode, equals('heuristic_only'));
      expect(out.response.riskScore, equals(0));
      expect(out.response.summary, contains('does NOT guarantee'));
      expect(
        out.response.threatIntelligence.every((t) => t.status == 'disabled'),
        isTrue,
      );
      expect(
        out.response.limitations.join(' '),
        contains('HTTPS encryption only protects data in transit'),
      );
    });
  });
}
