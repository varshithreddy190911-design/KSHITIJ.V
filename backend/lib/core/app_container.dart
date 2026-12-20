import 'package:kshitij_v_backend/auth/supabase_auth_verifier.dart';
import 'package:kshitij_v_backend/config/settings.dart';
import 'package:kshitij_v_backend/repositories/crowdshield_repository.dart';
import 'package:kshitij_v_backend/repositories/user_data_repository.dart';
import 'package:kshitij_v_backend/security/rate_limiter.dart';
import 'package:kshitij_v_backend/services/analysis/message_analyzer.dart';
import 'package:kshitij_v_backend/services/crowdshield/crowdshield_service.dart';
import 'package:kshitij_v_backend/services/screenshot/ocr_service.dart';
import 'package:kshitij_v_backend/services/url_intel/url_intel_service.dart';

/// Singleton service container wired once at process boot and injected via
/// Dart Frog middleware so route handlers stay thin and testable.
class AppContainer {
  AppContainer({
    required this.settings,
    required this.messageAnalyzer,
    required this.urlIntelService,
    required this.ocrProvider,
    required this.authVerifier,
    required this.crowdShieldService,
    required this.userDataRepository,
    required this.scanLimiter,
    required this.urlLimiter,
    required this.screenshotLimiter,
    required this.crowdShieldReadLimiter,
    required this.crowdShieldWriteLimiter,
  });

  factory AppContainer.fromEnvironment() {
    final settings = AppSettings.fromEnvironment();
    final crowdShieldRepo = SupabaseCrowdShieldRepository(settings);
    return AppContainer(
      settings: settings,
      messageAnalyzer: const MockRuleMessageAnalyzer(),
      urlIntelService: UrlIntelService(settings),
      ocrProvider: TesseractOcrProvider(
        tesseractCmd: settings.tesseractCmd,
        timeoutSeconds: settings.ocrTimeoutSeconds,
        maxConcurrentJobs: settings.ocrMaxConcurrentJobs,
      ),
      authVerifier: HttpSupabaseAuthVerifier(settings),
      crowdShieldService: CrowdShieldService(settings, crowdShieldRepo),
      userDataRepository: SupabaseUserDataRepository(settings),
      scanLimiter: SlidingWindowRateLimiter(
        maxRequests: settings.scanRateLimitRequests,
        windowSeconds: settings.scanRateLimitWindowSeconds,
      ),
      urlLimiter: SlidingWindowRateLimiter(
        maxRequests: settings.urlCheckRateLimitRequests,
        windowSeconds: settings.urlCheckRateLimitWindowSeconds,
      ),
      screenshotLimiter: SlidingWindowRateLimiter(
        maxRequests: settings.screenshotRateLimitRequests,
        windowSeconds: settings.screenshotRateLimitWindowSeconds,
      ),
      crowdShieldReadLimiter: SlidingWindowRateLimiter(
        maxRequests: settings.crowdShieldReadRateLimitRequests,
        windowSeconds: settings.crowdShieldReadRateLimitWindowSeconds,
      ),
      crowdShieldWriteLimiter: SlidingWindowRateLimiter(
        maxRequests: settings.crowdShieldWriteRateLimitRequests,
        windowSeconds: settings.crowdShieldWriteRateLimitWindowSeconds,
      ),
    );
  }

  final AppSettings settings;
  final MockRuleMessageAnalyzer messageAnalyzer;
  final UrlIntelService urlIntelService;
  final LocalOcrProvider ocrProvider;
  final SupabaseAuthVerifier authVerifier;
  final CrowdShieldService crowdShieldService;
  final SupabaseUserDataRepository userDataRepository;
  final SlidingWindowRateLimiter scanLimiter;
  final SlidingWindowRateLimiter urlLimiter;
  final SlidingWindowRateLimiter screenshotLimiter;
  final SlidingWindowRateLimiter crowdShieldReadLimiter;
  final SlidingWindowRateLimiter crowdShieldWriteLimiter;
}

final AppContainer appContainer = AppContainer.fromEnvironment();
