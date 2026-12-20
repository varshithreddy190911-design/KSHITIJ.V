import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Response onRequest(RequestContext context) {
  if (context.request.method != HttpMethod.get) {
    return methodNotAllowed(['GET']);
  }
  final s = context.read<AppContainer>().settings;
  return Response.json(
    body: {
      'service': s.appName,
      'tagline': "Don't Trust. Verify.",
      'version': s.appVersion,
      'current_phase': s.appPhase,
      'features': [
        {
          'id': 'foundation',
          'name': 'Dart Frog Security Foundation',
          'phase': 1,
          'status': 'implemented',
          'summary':
              'Versioned Dart Frog REST API with strict CORS, security headers, body limits, rate limiting, and safe error handling.',
        },
        {
          'id': 'universal_scanner',
          'name': 'Message Phishing Scanner & Scam DNA',
          'phase': 2,
          'status': 'mock_mode',
          'summary':
              'Stateless deterministic rule-based phishing & social engineering analysis with prompt-injection defense.',
        },
        {
          'id': 'accounts_history',
          'name': 'Supabase Auth, Profiles & Scan History',
          'phase': 3,
          'status': 'implemented',
          'summary':
              'JWT-verified Supabase Auth, user profiles, privacy preferences, and RLS-enforced scan history.',
        },
        {
          'id': 'url_intelligence',
          'name': 'URL Intelligence (Zero-Fetch Heuristics)',
          'phase': 4,
          'status': 'heuristic_only',
          'summary':
              'Offline URL structure inspection with zero DNS lookups, fetches, or redirects. Optional external intel gated by consent.',
        },
        {
          'id': 'screenshot_ocr',
          'name': 'Screenshot Scanner (Zero-Persistence OCR)',
          'phase': 5,
          'status': 'implemented',
          'summary':
              'In-memory magic-byte validation, stdin/stdout local Tesseract OCR, and zero disk persistence.',
        },
        {
          'id': 'crowdshield',
          'name': 'CrowdShield — Community Intelligence',
          'phase': 6,
          'status': s.isCrowdShieldReady ? 'implemented' : 'planned',
          'summary':
              'Opaque keyed HMAC signatures, strict >= 2 distinct-user corroboration, zero raw messages or exposed identities.',
        },
      ],
    },
  );
}
