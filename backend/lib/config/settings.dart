import 'dart:io';

/// Immutable, validated server configuration for the KSHITIJ.V Dart Frog API.
///
/// Never logs or serializes secret values (service-role key, HMAC secrets, API keys).
class AppSettings {
  const AppSettings({
    this.environment = 'development',
    this.appName = 'KSHITIJ.V API',
    this.appVersion = '1.0.0',
    this.appPhase = 'KSHITIJ.V v1.0 (Dart Frog + Flutter)',
    this.corsOrigins =
        'http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080',
    this.maxRequestSizeBytes = 1048576,
    this.analysisProvider = 'mock',
    this.maxScanMessageLength = 10000,
    this.scanRateLimitRequests = 30,
    this.scanRateLimitWindowSeconds = 60,
    this.geminiApiKey,
    this.geminiModel = 'gemini-2.5-flash',
    this.urlIntelEnabled = false,
    this.maxUrlLength = 2048,
    this.urlCheckRateLimitRequests = 30,
    this.urlCheckRateLimitWindowSeconds = 60,
    this.googleSafeBrowsingApiKey,
    this.virusTotalApiKey,
    this.maxScreenshotUploadBytes = 5242880,
    this.maxScreenshotDimension = 6000,
    this.maxScreenshotPixels = 20000000,
    this.ocrTimeoutSeconds = 10,
    this.ocrMaxConcurrentJobs = 2,
    this.screenshotRateLimitRequests = 10,
    this.screenshotRateLimitWindowSeconds = 60,
    this.tesseractCmd,
    this.crowdShieldEnabled = false,
    this.supabaseUrl,
    this.supabasePublishableKey,
    this.supabaseServiceRoleKey,
    this.crowdShieldHmacSecret,
    this.crowdShieldHmacKeyVersion = 1,
    this.crowdShieldPreviousHmacSecret,
    this.crowdShieldPreviousHmacKeyVersion,
    this.crowdShieldMinPublicDistinctUsers = 2,
    this.crowdShieldSimilarityThreshold = 0.72,
    this.crowdShieldReportCooldownSeconds = 3600,
    this.crowdShieldMaxCandidateClusters = 500,
    this.crowdShieldTimeoutSeconds = 5,
    this.crowdShieldReadRateLimitRequests = 60,
    this.crowdShieldReadRateLimitWindowSeconds = 60,
    this.crowdShieldWriteRateLimitRequests = 20,
    this.crowdShieldWriteRateLimitWindowSeconds = 60,
  });

  final String environment;
  final String appName;
  final String appVersion;
  final String appPhase;
  final String corsOrigins;
  final int maxRequestSizeBytes;

  final String analysisProvider;
  final int maxScanMessageLength;
  final int scanRateLimitRequests;
  final int scanRateLimitWindowSeconds;
  final String? geminiApiKey;
  final String geminiModel;

  final bool urlIntelEnabled;
  final int maxUrlLength;
  final int urlCheckRateLimitRequests;
  final int urlCheckRateLimitWindowSeconds;
  final String? googleSafeBrowsingApiKey;
  final String? virusTotalApiKey;

  final int maxScreenshotUploadBytes;
  final int maxScreenshotDimension;
  final int maxScreenshotPixels;
  final int ocrTimeoutSeconds;
  final int ocrMaxConcurrentJobs;
  final int screenshotRateLimitRequests;
  final int screenshotRateLimitWindowSeconds;
  final String? tesseractCmd;

  final bool crowdShieldEnabled;
  final String? supabaseUrl;
  final String? supabasePublishableKey;
  final String? supabaseServiceRoleKey;
  final String? crowdShieldHmacSecret;
  final int crowdShieldHmacKeyVersion;
  final String? crowdShieldPreviousHmacSecret;
  final int? crowdShieldPreviousHmacKeyVersion;
  final int crowdShieldMinPublicDistinctUsers;
  final double crowdShieldSimilarityThreshold;
  final int crowdShieldReportCooldownSeconds;
  final int crowdShieldMaxCandidateClusters;
  final int crowdShieldTimeoutSeconds;
  final int crowdShieldReadRateLimitRequests;
  final int crowdShieldReadRateLimitWindowSeconds;
  final int crowdShieldWriteRateLimitRequests;
  final int crowdShieldWriteRateLimitWindowSeconds;

  bool get isProduction => environment.toLowerCase() == 'production';

  List<String> get corsOriginList => corsOrigins
      .split(',')
      .map((o) => o.trim())
      .where((o) => o.isNotEmpty && (!isProduction || o != '*'))
      .toList(growable: false);

  bool get hasSafeBrowsingKey =>
      googleSafeBrowsingApiKey != null &&
      googleSafeBrowsingApiKey!.trim().isNotEmpty;

  bool get hasVirusTotalKey =>
      virusTotalApiKey != null && virusTotalApiKey!.trim().isNotEmpty;

  bool get hasSupabaseAuthConfig =>
      _isNonEmpty(supabaseUrl) && _isNonEmpty(supabasePublishableKey);

  bool get hasSupabaseServiceConfig =>
      _isNonEmpty(supabaseUrl) && _isNonEmpty(supabaseServiceRoleKey);

  bool get hasValidHmacSecret =>
      crowdShieldHmacSecret != null &&
      crowdShieldHmacSecret!.trim().length >= 32;

  bool get hasPreviousHmacConfig =>
      crowdShieldPreviousHmacSecret != null &&
      crowdShieldPreviousHmacSecret!.trim().length >= 32 &&
      crowdShieldPreviousHmacKeyVersion != null &&
      crowdShieldPreviousHmacKeyVersion! >= 1;

  bool get isCrowdShieldReady =>
      crowdShieldEnabled &&
      hasSupabaseServiceConfig &&
      hasValidHmacSecret &&
      crowdShieldHmacKeyVersion >= 1;

  static bool _isNonEmpty(String? v) => v != null && v.trim().isNotEmpty;

  /// Load settings from process environment overlaid on top of an optional `.env` file.
  static AppSettings fromEnvironment({String envFilePath = '.env'}) {
    final fileValues = _parseDotEnv(envFilePath);

    String? getRaw(String key) {
      final envVal = Platform.environment[key];
      if (envVal != null && envVal.isNotEmpty) return envVal;
      return fileValues[key];
    }

    String getString(String key, String fallback) {
      final v = getRaw(key)?.trim();
      return (v == null || v.isEmpty) ? fallback : v;
    }

    String? getOpt(String key) {
      final v = getRaw(key)?.trim();
      return (v == null || v.isEmpty) ? null : v;
    }

    int getInt(String key, int fallback, {int min = 0}) {
      final parsed = int.tryParse(getRaw(key)?.trim() ?? '');
      if (parsed == null || parsed < min) return fallback;
      return parsed;
    }

    int? getOptInt(String key) {
      final v = getRaw(key)?.trim();
      if (v == null || v.isEmpty) return null;
      return int.tryParse(v);
    }

    double getDouble(String key, double fallback) {
      final parsed = double.tryParse(getRaw(key)?.trim() ?? '');
      return parsed ?? fallback;
    }

    bool getBool(String key, bool fallback) {
      final v = getRaw(key)?.trim().toLowerCase();
      if (v == null || v.isEmpty) return fallback;
      return v == 'true' || v == '1' || v == 'yes';
    }

    final environment = getString('ENVIRONMENT', 'development');
    final corsOrigins = getString(
      'CORS_ORIGINS',
      'http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080',
    );
    if (environment.toLowerCase() == 'production' &&
        corsOrigins.split(',').any((o) => o.trim() == '*')) {
      throw StateError('Wildcard CORS origin (*) is forbidden in production.');
    }

    final minDistinct = getInt(
      'CROWDSHIELD_MIN_PUBLIC_DISTINCT_USERS',
      2,
      min: 2,
    );

    return AppSettings(
      environment: environment,
      appName: getString('APP_NAME', 'KSHITIJ.V API'),
      appVersion: getString('APP_VERSION', '1.0.0'),
      appPhase: getString('APP_PHASE', 'KSHITIJ.V v1.0 (Dart Frog + Flutter)'),
      corsOrigins: corsOrigins,
      maxRequestSizeBytes: getInt('MAX_REQUEST_SIZE_BYTES', 1048576, min: 1024),
      analysisProvider: getString('ANALYSIS_PROVIDER', 'mock').toLowerCase(),
      maxScanMessageLength:
          getInt('MAX_SCAN_MESSAGE_LENGTH', 10000, min: 100),
      scanRateLimitRequests: getInt('SCAN_RATE_LIMIT_REQUESTS', 30, min: 1),
      scanRateLimitWindowSeconds:
          getInt('SCAN_RATE_LIMIT_WINDOW_SECONDS', 60, min: 1),
      geminiApiKey: getOpt('GEMINI_API_KEY'),
      geminiModel: getString('GEMINI_MODEL', 'gemini-2.5-flash'),
      urlIntelEnabled: getBool('URL_INTEL_ENABLED', false),
      maxUrlLength: getInt('MAX_URL_LENGTH', 2048, min: 64),
      urlCheckRateLimitRequests:
          getInt('URL_CHECK_RATE_LIMIT_REQUESTS', 30, min: 1),
      urlCheckRateLimitWindowSeconds:
          getInt('URL_CHECK_RATE_LIMIT_WINDOW_SECONDS', 60, min: 1),
      googleSafeBrowsingApiKey: getOpt('GOOGLE_SAFE_BROWSING_API_KEY'),
      virusTotalApiKey: getOpt('VIRUSTOTAL_API_KEY'),
      maxScreenshotUploadBytes:
          getInt('MAX_SCREENSHOT_UPLOAD_BYTES', 5242880, min: 1024),
      maxScreenshotDimension:
          getInt('MAX_SCREENSHOT_DIMENSION', 6000, min: 64),
      maxScreenshotPixels:
          getInt('MAX_SCREENSHOT_PIXELS', 20000000, min: 4096),
      ocrTimeoutSeconds: getInt('OCR_TIMEOUT_SECONDS', 10, min: 1),
      ocrMaxConcurrentJobs: getInt('OCR_MAX_CONCURRENT_JOBS', 2, min: 1),
      screenshotRateLimitRequests:
          getInt('SCREENSHOT_RATE_LIMIT_REQUESTS', 10, min: 1),
      screenshotRateLimitWindowSeconds:
          getInt('SCREENSHOT_RATE_LIMIT_WINDOW_SECONDS', 60, min: 1),
      tesseractCmd: getOpt('TESSERACT_CMD'),
      crowdShieldEnabled: getBool('CROWDSHIELD_ENABLED', false),
      supabaseUrl: getOpt('SUPABASE_URL'),
      supabasePublishableKey: getOpt('SUPABASE_PUBLISHABLE_KEY'),
      supabaseServiceRoleKey: getOpt('SUPABASE_SERVICE_ROLE_KEY'),
      crowdShieldHmacSecret: getOpt('CROWDSHIELD_HMAC_SECRET'),
      crowdShieldHmacKeyVersion:
          getInt('CROWDSHIELD_HMAC_KEY_VERSION', 1, min: 1),
      crowdShieldPreviousHmacSecret: getOpt('CROWDSHIELD_PREVIOUS_HMAC_SECRET'),
      crowdShieldPreviousHmacKeyVersion:
          getOptInt('CROWDSHIELD_PREVIOUS_HMAC_KEY_VERSION'),
      crowdShieldMinPublicDistinctUsers: minDistinct < 2 ? 2 : minDistinct,
      crowdShieldSimilarityThreshold:
          getDouble('CROWDSHIELD_SIMILARITY_THRESHOLD', 0.72),
      crowdShieldReportCooldownSeconds:
          getInt('CROWDSHIELD_REPORT_COOLDOWN_SECONDS', 3600, min: 0),
      crowdShieldMaxCandidateClusters:
          getInt('CROWDSHIELD_MAX_CANDIDATE_CLUSTERS', 500, min: 1),
      crowdShieldTimeoutSeconds:
          getInt('CROWDSHIELD_TIMEOUT_SECONDS', 5, min: 1),
      crowdShieldReadRateLimitRequests:
          getInt('CROWDSHIELD_READ_RATE_LIMIT_REQUESTS', 60, min: 1),
      crowdShieldReadRateLimitWindowSeconds:
          getInt('CROWDSHIELD_READ_RATE_LIMIT_WINDOW_SECONDS', 60, min: 1),
      crowdShieldWriteRateLimitRequests:
          getInt('CROWDSHIELD_WRITE_RATE_LIMIT_REQUESTS', 20, min: 1),
      crowdShieldWriteRateLimitWindowSeconds:
          getInt('CROWDSHIELD_WRITE_RATE_LIMIT_WINDOW_SECONDS', 60, min: 1),
    );
  }

  static Map<String, String> _parseDotEnv(String path) {
    final file = File(path);
    if (!file.existsSync()) return const {};
    final map = <String, String>{};
    for (final rawLine in file.readAsLinesSync()) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      final eqIdx = line.indexOf('=');
      if (eqIdx <= 0) continue;
      final key = line.substring(0, eqIdx).trim();
      var value = line.substring(eqIdx + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'"))) {
        if (value.length >= 2) {
          value = value.substring(1, value.length - 1);
        }
      }
      map[key] = value;
    }
    return map;
  }
}
