import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/features/authentication/presentation/login_screen.dart';
import 'package:kshitij_v/features/authentication/presentation/onboarding_screen.dart';
import 'package:kshitij_v/features/authentication/presentation/register_screen.dart';
import 'package:kshitij_v/features/authentication/presentation/splash_screen.dart';
import 'package:kshitij_v/features/crowdshield/presentation/community_reporting_screen.dart';
import 'package:kshitij_v/features/crowdshield/presentation/crowdshield_pattern_detail_screen.dart';
import 'package:kshitij_v/features/crowdshield/presentation/crowdshield_screen.dart';
import 'package:kshitij_v/features/dashboard/presentation/dashboard_screen.dart';
import 'package:kshitij_v/features/message_scanner/presentation/message_scanner_screen.dart';
import 'package:kshitij_v/features/privacy/presentation/privacy_screen.dart';
import 'package:kshitij_v/features/profile/presentation/profile_screen.dart';
import 'package:kshitij_v/features/scan_history/presentation/scan_history_screen.dart';
import 'package:kshitij_v/features/scan_results/presentation/scan_results_screen.dart';
import 'package:kshitij_v/features/screenshot_scanner/presentation/screenshot_scanner_screen.dart';
import 'package:kshitij_v/features/settings/presentation/about_screen.dart';
import 'package:kshitij_v/features/settings/presentation/settings_screen.dart';
import 'package:kshitij_v/features/url_scanner/presentation/url_scanner_screen.dart';
import 'package:kshitij_v/shared/models/models.dart';
import 'package:kshitij_v/shared/widgets/app_shell.dart';

final GlobalKey<NavigatorState> _rootNavKey = GlobalKey<NavigatorState>();
final GlobalKey<NavigatorState> _shellNavKey = GlobalKey<NavigatorState>();

GoRouter createAppRouter({String initialLocation = '/'}) {
  return GoRouter(
    navigatorKey: _rootNavKey,
    initialLocation: initialLocation,
    routes: [
      GoRoute(
        path: '/',
        builder: (_, __) => const SplashScreen(),
      ),
      GoRoute(
        path: '/onboarding',
        builder: (_, __) => const OnboardingScreen(),
      ),
      GoRoute(
        path: '/login',
        builder: (_, __) => const LoginScreen(),
      ),
      GoRoute(
        path: '/register',
        builder: (_, __) => const RegisterScreen(),
      ),
      ShellRoute(
        navigatorKey: _shellNavKey,
        builder: (context, state, child) => KshitijAppShell(child: child),
        routes: [
          GoRoute(
            path: '/dashboard',
            pageBuilder: (_, __) => const NoTransitionPage(child: DashboardScreen()),
          ),
          GoRoute(
            path: '/url-scanner',
            pageBuilder: (_, __) => const NoTransitionPage(child: UrlScannerScreen()),
          ),
          GoRoute(
            path: '/message-scanner',
            pageBuilder: (_, __) => const NoTransitionPage(child: MessageScannerScreen()),
          ),
          GoRoute(
            path: '/screenshot-scanner',
            pageBuilder: (_, __) => const NoTransitionPage(child: ScreenshotScannerScreen()),
          ),
          GoRoute(
            path: '/crowdshield',
            pageBuilder: (_, __) => const NoTransitionPage(child: CrowdShieldScreen()),
          ),
          GoRoute(
            path: '/crowdshield/pattern',
            builder: (_, state) => CrowdShieldPatternDetailScreen(
              cluster: state.extra is CrowdShieldCluster
                  ? state.extra as CrowdShieldCluster
                  : null,
            ),
          ),
          GoRoute(
            path: '/crowdshield/report',
            builder: (_, __) => const CommunityReportingScreen(),
          ),
          GoRoute(
            path: '/history',
            pageBuilder: (_, __) => const NoTransitionPage(child: ScanHistoryScreen()),
          ),
          GoRoute(
            path: '/results',
            builder: (_, __) => const ScanResultsScreen(),
          ),
          GoRoute(
            path: '/profile',
            builder: (_, __) => const ProfileScreen(),
          ),
          GoRoute(
            path: '/settings',
            pageBuilder: (_, __) => const NoTransitionPage(child: SettingsScreen()),
          ),
          GoRoute(
            path: '/privacy',
            builder: (_, __) => const PrivacyScreen(),
          ),
          GoRoute(
            path: '/about',
            builder: (_, __) => const AboutScreen(),
          ),
        ],
      ),
    ],
  );
}
