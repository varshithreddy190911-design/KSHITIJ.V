/// Public build-time configuration passed via `--dart-define`.
///
/// SECURITY: NEVER pass Supabase service-role keys, HMAC secrets, Gemini keys,
/// Safe Browsing keys, or VirusTotal keys to Flutter.
abstract final class AppConfig {
  static const String appName = 'KSHITIJ.V';
  static const String tagline = "Don't Trust. Verify.";
  static const String version = '1.0.0';

  static const String apiBaseUrl = String.fromEnvironment(
    'API_BASE_URL',
    defaultValue: 'http://localhost:8080',
  );

  static const String supabaseUrl = String.fromEnvironment(
    'SUPABASE_URL',
    defaultValue: '',
  );

  static const String supabasePublishableKey = String.fromEnvironment(
    'SUPABASE_PUBLISHABLE_KEY',
    defaultValue: '',
  );

  static bool get hasSupabaseConfig =>
      supabaseUrl.trim().isNotEmpty && supabasePublishableKey.trim().isNotEmpty;

  static const List<CyberResource> indiaResources = [
    CyberResource(
      name: 'National Cyber Crime Portal',
      detail: 'Report online financial or digital fraud officially.',
      url: 'https://cybercrime.gov.in/',
      label: 'cybercrime.gov.in',
    ),
    CyberResource(
      name: 'Cybercrime Helpline (1930)',
      detail: 'Immediate 24x7 toll-free helpline for financial fraud in India.',
      url: 'tel:1930',
      label: 'Call 1930',
    ),
    CyberResource(
      name: 'Sanchar Saathi',
      detail: 'Report suspicious calls, SMS, and manage mobile connections.',
      url: 'https://sancharsaathi.gov.in/',
      label: 'sancharsaathi.gov.in',
    ),
  ];
}

class CyberResource {
  const CyberResource({
    required this.name,
    required this.detail,
    required this.url,
    required this.label,
  });

  final String name;
  final String detail;
  final String url;
  final String label;
}
