import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class _NavTarget {
  const _NavTarget(this.label, this.route, this.icon, this.selectedIcon);
  final String label;
  final String route;
  final IconData icon;
  final IconData selectedIcon;
}

const List<_NavTarget> _navTargets = [
  _NavTarget('Overview', '/dashboard', Icons.space_dashboard_outlined, Icons.space_dashboard_rounded),
  _NavTarget('URL Scan', '/url-scanner', Icons.link_outlined, Icons.link_rounded),
  _NavTarget('Message', '/message-scanner', Icons.mark_chat_unread_outlined, Icons.mark_chat_unread_rounded),
  _NavTarget('Screenshot', '/screenshot-scanner', Icons.document_scanner_outlined, Icons.document_scanner_rounded),
  _NavTarget('CrowdShield', '/crowdshield', Icons.hub_outlined, Icons.hub_rounded),
  _NavTarget('History', '/history', Icons.history_outlined, Icons.history_rounded),
  _NavTarget('Settings', '/settings', Icons.tune_outlined, Icons.tune_rounded),
];

/// Adaptive navigation shell: Bottom NavigationBar on mobile, persistent NavigationRail on desktop/tablet.
class KshitijAppShell extends ConsumerWidget {
  const KshitijAppShell({super.key, required this.child});

  final Widget child;

  int _selectedIndex(String location) {
    for (var i = 0; i < _navTargets.length; i++) {
      if (location.startsWith(_navTargets[i].route)) return i;
    }
    return 0;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final location = GoRouterState.of(context).matchedLocation;
    final selectedIdx = _selectedIndex(location);
    final isWide = MediaQuery.sizeOf(context).width >= 880;
    final isDark = ref.watch(themeModeProvider) == ThemeMode.dark;
    final healthAsync = ref.watch(healthStatusProvider);
    final offlinePref = ref.watch(privacyPrefsProvider).offlineModePreferred;

    final isOnline =
        !offlinePref && (healthAsync.valueOrNull?.isOnline ?? false);

    if (isWide) {
      return Scaffold(
        body: Row(
          children: [
            Container(
              width: 248,
              decoration: BoxDecoration(
                color: isDark ? AppTokens.darkSurface : AppTokens.lightSurface,
                border: Border(
                  right: BorderSide(
                    color: isDark ? AppTokens.darkBorder : AppTokens.lightBorder,
                  ),
                ),
              ),
              child: SafeArea(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Padding(
                      padding: const EdgeInsets.fromLTRB(20, 22, 16, 18),
                      child: InkWell(
                        onTap: () => context.go('/dashboard'),
                        borderRadius: BorderRadius.circular(12),
                        child: const KshitijBrandLogo(size: 36),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16),
                      child: _ApiStatusPill(isOnline: isOnline, offlineForced: offlinePref),
                    ),
                    const SizedBox(height: 16),
                    Expanded(
                      child: ListView.separated(
                        padding: const EdgeInsets.symmetric(horizontal: 12),
                        itemCount: _navTargets.length,
                        separatorBuilder: (_, __) => const SizedBox(height: 4),
                        itemBuilder: (context, i) {
                          final t = _navTargets[i];
                          final active = i == selectedIdx;
                          return Material(
                            color: active
                                ? AppTokens.electricBlue.withValues(alpha: 0.14)
                                : Colors.transparent,
                            borderRadius: BorderRadius.circular(12),
                            child: InkWell(
                              onTap: () => context.go(t.route),
                              borderRadius: BorderRadius.circular(12),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 14,
                                  vertical: 12,
                                ),
                                child: Row(
                                  children: [
                                    Icon(
                                      active ? t.selectedIcon : t.icon,
                                      size: 20,
                                      color: active
                                          ? AppTokens.cyberCyan
                                          : (isDark
                                              ? AppTokens.darkTextSecondary
                                              : AppTokens.lightTextSecondary),
                                    ),
                                    const SizedBox(width: 12),
                                    Text(
                                      t.label,
                                      style: TextStyle(
                                        fontSize: 13.5,
                                        fontWeight: active
                                            ? FontWeight.w700
                                            : FontWeight.w500,
                                        color: active
                                            ? (isDark
                                                ? Colors.white
                                                : AppTokens.royalBlue)
                                            : (isDark
                                                ? AppTokens.darkTextSecondary
                                                : AppTokens.lightTextSecondary),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          );
                        },
                      ),
                    ),
                    const Divider(height: 1),
                    Padding(
                      padding: const EdgeInsets.all(14),
                      child: Row(
                        children: [
                          Expanded(
                            child: OutlinedButton.icon(
                              onPressed: () => context.go('/profile'),
                              icon: const Icon(Icons.person_outline_rounded, size: 18),
                              label: const Text('Profile'),
                            ),
                          ),
                          const SizedBox(width: 8),
                          IconButton.outlined(
                            tooltip: isDark ? 'Switch to light theme' : 'Switch to dark theme',
                            onPressed: () =>
                                ref.read(themeModeProvider.notifier).toggle(),
                            icon: Icon(
                              isDark ? Icons.light_mode_outlined : Icons.dark_mode_outlined,
                              size: 18,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
            Expanded(child: child),
          ],
        ),
      );
    }

    // Mobile layout with 5 focused bottom nav destinations.
    const mobileIndices = [0, 1, 2, 4, 5];
    final mobileSelected = mobileIndices.indexOf(selectedIdx);

    return Scaffold(
      body: child,
      bottomNavigationBar: NavigationBar(
        selectedIndex: mobileSelected < 0 ? 0 : mobileSelected,
        onDestinationSelected: (idx) =>
            context.go(_navTargets[mobileIndices[idx]].route),
        destinations: [
          for (final mi in mobileIndices)
            NavigationDestination(
              icon: Icon(_navTargets[mi].icon),
              selectedIcon: Icon(_navTargets[mi].selectedIcon),
              label: _navTargets[mi].label,
            ),
        ],
      ),
    );
  }
}

class _ApiStatusPill extends StatelessWidget {
  const _ApiStatusPill({required this.isOnline, required this.offlineForced});
  final bool isOnline;
  final bool offlineForced;

  @override
  Widget build(BuildContext context) {
    final color = isOnline ? AppTokens.riskLow : AppTokens.riskMedium;
    final label = offlineForced
        ? 'Offline Mode Enabled'
        : (isOnline ? 'API Engine Connected' : 'Local Offline Mode');
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        children: [
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              label,
              style: TextStyle(
                color: color,
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
              ),
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
    );
  }
}
