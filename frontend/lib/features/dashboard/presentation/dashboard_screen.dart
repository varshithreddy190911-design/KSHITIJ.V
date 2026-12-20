import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';
import 'package:url_launcher/url_launcher.dart';

class DashboardScreen extends ConsumerWidget {
  const DashboardScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final auth = ref.watch(authProvider);
    final prefs = ref.watch(privacyPrefsProvider);
    final history = ref.watch(scanHistoryProvider);
    final healthAsync = ref.watch(healthStatusProvider);
    final csStatsAsync = ref.watch(crowdShieldStatsProvider);
    final isOnline =
        !prefs.offlineModePreferred && (healthAsync.valueOrNull?.isOnline ?? false);

    final greeting = prefs.displayName.isNotEmpty
        ? 'Welcome back, ${prefs.displayName}'
        : (auth.email != null
            ? 'Welcome, ${auth.email!.split('@').first}'
            : 'Security Command Center');

    return Scaffold(
      appBar: AppBar(
        title: MediaQuery.sizeOf(context).width < 880
            ? const KshitijBrandLogo(size: 24)
            : Text(greeting),
        actions: [
          IconButton(
            tooltip: 'Refresh live status',
            onPressed: () {
              ref.invalidate(healthStatusProvider);
              ref.invalidate(crowdShieldStatsProvider);
            },
            icon: const Icon(Icons.refresh_rounded),
          ),
          IconButton(
            tooltip: 'Settings & Theme',
            onPressed: () => context.go('/settings'),
            icon: const Icon(Icons.tune_rounded),
          ),
          IconButton(
            tooltip: 'Profile & Account',
            onPressed: () => context.go(auth.isAuthenticated ? '/profile' : '/login'),
            icon: Icon(
              auth.isAuthenticated
                  ? Icons.verified_user_rounded
                  : Icons.person_outline_rounded,
            ),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () async {
          ref.invalidate(healthStatusProvider);
          ref.invalidate(crowdShieldStatsProvider);
        },
        child: SingleChildScrollView(
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.fromLTRB(20, 10, 20, 28),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1120),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (!isOnline) ...[
                    OfflineBanner(
                      message: prefs.offlineModePreferred
                          ? 'Offline Mode is enabled by preference — scanners run locally on your device.'
                          : 'Backend API unavailable — URL & Message scanners continue running locally with honest offline labels.',
                    ),
                    const SizedBox(height: 16),
                  ],

                  // Hero Security Overview Card
                  Container(
                    padding: const EdgeInsets.all(24),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(AppTokens.rXl),
                      gradient: LinearGradient(
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                        colors: isDark
                            ? const [Color(0xFF102042), Color(0xFF0A1429)]
                            : const [Color(0xFF1E3A8A), Color(0xFF0F2557)],
                      ),
                      border: Border.all(
                        color: AppTokens.electricBlue.withValues(alpha: 0.3),
                      ),
                    ),
                    child: LayoutBuilder(
                      builder: (context, constraints) {
                        final stacked = constraints.maxWidth < 680;
                        final left = Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 5,
                              ),
                              decoration: BoxDecoration(
                                color: AppTokens.cyberCyan.withValues(alpha: 0.16),
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: const Text(
                                "DON'T TRUST. VERIFY.",
                                style: TextStyle(
                                  color: AppTokens.cyberCyan,
                                  fontSize: 11,
                                  fontWeight: FontWeight.w800,
                                  letterSpacing: 1.2,
                                ),
                              ),
                            ),
                            const SizedBox(height: 14),
                            const Text(
                              'Inspect suspicious links, messages & screenshots before you act.',
                              style: TextStyle(
                                color: Colors.white,
                                fontSize: 22,
                                fontWeight: FontWeight.w700,
                                height: 1.25,
                              ),
                            ),
                            const SizedBox(height: 10),
                            const Text(
                              'Zero-fetch URL analysis, deterministic scam heuristics, in-memory OCR, and privacy-preserving CrowdShield intelligence.',
                              style: TextStyle(
                                color: Color(0xFFCBD5E1),
                                fontSize: 13.5,
                                height: 1.45,
                              ),
                            ),
                            const SizedBox(height: 18),
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                FilledButton.icon(
                                  onPressed: () => context.go('/message-scanner'),
                                  icon: const Icon(Icons.mark_chat_unread_rounded, size: 18),
                                  label: const Text('Scan Message'),
                                ),
                                OutlinedButton.icon(
                                  style: OutlinedButton.styleFrom(
                                    foregroundColor: Colors.white,
                                    side: const BorderSide(color: Color(0xFF334E80)),
                                  ),
                                  onPressed: () => context.go('/url-scanner'),
                                  icon: const Icon(Icons.link_rounded, size: 18),
                                  label: const Text('Check URL'),
                                ),
                              ],
                            ),
                          ],
                        );
                        final right = _MiniStatsCluster(
                          localScans: history.length,
                          online: isOnline,
                          crowdPatterns: csStatsAsync.valueOrNull?.activePatterns,
                        );
                        if (stacked) {
                          return Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [left, const SizedBox(height: 20), right],
                          );
                        }
                        return Row(
                          children: [
                            Expanded(flex: 3, child: left),
                            const SizedBox(width: 24),
                            Expanded(flex: 2, child: right),
                          ],
                        );
                      },
                    ),
                  ),

                  const SizedBox(height: 22),
                  Text('Quick Scan Tools', style: theme.textTheme.titleLarge),
                  const SizedBox(height: 12),
                  LayoutBuilder(
                    builder: (context, c) {
                      final cols = c.maxWidth >= 900
                          ? 4
                          : c.maxWidth >= 580
                              ? 2
                              : 1;
                      final itemWidth = (c.maxWidth - (cols - 1) * 12) / cols;
                      return Wrap(
                        spacing: 12,
                        runSpacing: 12,
                        children: [
                          SizedBox(
                            width: itemWidth,
                            child: _ActionTile(
                              icon: Icons.link_rounded,
                              accent: AppTokens.electricBlue,
                              title: 'URL Scanner',
                              subtitle: 'Zero-fetch domain, punycode & SSRF check',
                              onTap: () => context.go('/url-scanner'),
                            ),
                          ),
                          SizedBox(
                            width: itemWidth,
                            child: _ActionTile(
                              icon: Icons.mark_chat_unread_rounded,
                              accent: AppTokens.cyberCyan,
                              title: 'Message Scanner',
                              subtitle: 'SMS, WhatsApp, email & Scam DNA tactics',
                              onTap: () => context.go('/message-scanner'),
                            ),
                          ),
                          SizedBox(
                            width: itemWidth,
                            child: _ActionTile(
                              icon: Icons.document_scanner_rounded,
                              accent: AppTokens.crowdIndigo,
                              title: 'Screenshot Scanner',
                              subtitle: 'In-memory OCR — zero images stored',
                              onTap: () => context.go('/screenshot-scanner'),
                            ),
                          ),
                          SizedBox(
                            width: itemWidth,
                            child: _ActionTile(
                              icon: Icons.hub_rounded,
                              accent: AppTokens.riskLow,
                              title: 'CrowdShield',
                              subtitle: 'Corroborated patterns (2+ distinct users)',
                              onTap: () => context.go('/crowdshield'),
                            ),
                          ),
                        ],
                      );
                    },
                  ),

                  const SizedBox(height: 24),
                  LayoutBuilder(
                    builder: (context, c) {
                      final wide = c.maxWidth >= 820;
                      final recentCard = Card(
                        child: Padding(
                          padding: const EdgeInsets.all(20),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      'Recent Scan Activity',
                                      style: theme.textTheme.titleMedium,
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ),
                                  TextButton(
                                    onPressed: () => context.go('/history'),
                                    child: const Text('View all'),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 10),
                              if (history.isEmpty)
                                const Padding(
                                  padding: EdgeInsets.symmetric(vertical: 20),
                                  child: Text(
                                    'No saved scans yet. Run a scan and opt in to save minimal metadata (raw messages and screenshots are never stored).',
                                  ),
                                )
                              else
                                ...history.take(4).map(
                                      (h) => ListTile(
                                        contentPadding: EdgeInsets.zero,
                                        leading: Icon(
                                          h.scanType == 'url'
                                              ? Icons.link_rounded
                                              : h.scanType == 'screenshot'
                                                  ? Icons.document_scanner_rounded
                                                  : Icons.chat_bubble_outline_rounded,
                                          color: AppTokens.riskColor(h.riskLevel),
                                        ),
                                        title: Text(
                                          h.riskLabel,
                                          style: const TextStyle(fontWeight: FontWeight.w600),
                                        ),
                                        subtitle: Text(
                                          '${h.scanType.toUpperCase()} • ${h.isOffline ? "Offline local" : "API"} • Score ${h.riskScore}',
                                          maxLines: 1,
                                        ),
                                        trailing: RiskBadge(level: h.riskLevel, compact: true),
                                        onTap: () {
                                          ref.read(latestScanResultProvider.notifier).state =
                                              h.toScanResult();
                                          context.push('/results');
                                        },
                                      ),
                                    ),
                            ],
                          ),
                        ),
                      );

                      final safetyCard = Card(
                        child: Padding(
                          padding: const EdgeInsets.all(20),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text('Privacy & Cyber Helplines', style: theme.textTheme.titleMedium),
                              const SizedBox(height: 10),
                              const Text(
                                'KSHITIJ.V provides risk assessments — never guarantees of safety. If money or credentials are compromised in India, act immediately:',
                                style: TextStyle(fontSize: 13),
                              ),
                              const SizedBox(height: 12),
                              ...AppConfig.indiaResources.map(
                                (r) => Padding(
                                  padding: const EdgeInsets.only(bottom: 10),
                                  child: Row(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      const Padding(
                                        padding: EdgeInsets.only(top: 2),
                                        child: Icon(
                                          Icons.support_agent_rounded,
                                          color: AppTokens.cyberCyan,
                                          size: 20,
                                        ),
                                      ),
                                      const SizedBox(width: 10),
                                      Expanded(
                                        child: Column(
                                          crossAxisAlignment: CrossAxisAlignment.start,
                                          children: [
                                            Text(
                                              r.name,
                                              style: const TextStyle(
                                                fontWeight: FontWeight.w600,
                                                fontSize: 13.5,
                                              ),
                                            ),
                                            const SizedBox(height: 2),
                                            Text(r.detail, style: theme.textTheme.bodySmall),
                                            Align(
                                              alignment: Alignment.centerLeft,
                                              child: TextButton(
                                                style: TextButton.styleFrom(
                                                  padding: EdgeInsets.zero,
                                                  minimumSize: const Size(0, 30),
                                                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                                                ),
                                                onPressed: () => launchUrl(Uri.parse(r.url)),
                                                child: Text(r.label),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                              const SizedBox(height: 6),
                              Wrap(
                                spacing: 8,
                                children: [
                                  ActionChip(
                                    avatar: const Icon(Icons.privacy_tip_outlined, size: 16),
                                    label: const Text('Privacy & Consent'),
                                    onPressed: () => context.go('/privacy'),
                                  ),
                                  ActionChip(
                                    avatar: const Icon(Icons.info_outline_rounded, size: 16),
                                    label: const Text('About KSHITIJ.V'),
                                    onPressed: () => context.go('/about'),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      );

                      if (!wide) {
                        return Column(
                          children: [recentCard, const SizedBox(height: 16), safetyCard],
                        );
                      }
                      return Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Expanded(child: recentCard),
                          const SizedBox(width: 16),
                          Expanded(child: safetyCard),
                        ],
                      );
                    },
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _MiniStatsCluster extends StatelessWidget {
  const _MiniStatsCluster({
    required this.localScans,
    required this.online,
    this.crowdPatterns,
  });

  final int localScans;
  final bool online;
  final int? crowdPatterns;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: Colors.black.withValues(alpha: 0.25),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: Colors.white.withValues(alpha: 0.12)),
      ),
      child: Column(
        children: [
          _StatLine('Engine Status', online ? 'Connected' : 'Local Offline',
              online ? AppTokens.riskLow : AppTokens.riskMedium),
          const Divider(color: Color(0x22FFFFFF), height: 20),
          _StatLine('Saved History Items', '$localScans', AppTokens.cyberCyan),
          const Divider(color: Color(0x22FFFFFF), height: 20),
          _StatLine('CrowdShield Patterns',
              crowdPatterns != null ? '$crowdPatterns' : '—', Colors.white),
        ],
      ),
    );
  }
}

class _StatLine extends StatelessWidget {
  const _StatLine(this.label, this.value, this.valueColor);
  final String label;
  final String value;
  final Color valueColor;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Expanded(
          child: Text(
            label,
            style: const TextStyle(color: Color(0xFFCBD5E1), fontSize: 12.5),
            overflow: TextOverflow.ellipsis,
          ),
        ),
        const SizedBox(width: 8),
        Text(
          value,
          style: TextStyle(
            color: valueColor,
            fontSize: 14,
            fontWeight: FontWeight.w700,
          ),
        ),
      ],
    );
  }
}

class _ActionTile extends StatelessWidget {
  const _ActionTile({
    required this.icon,
    required this.accent,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final IconData icon;
  final Color accent;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(AppTokens.rLg),
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 42,
                height: 42,
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Icon(icon, color: accent, size: 22),
              ),
              const SizedBox(height: 14),
              Text(title, style: Theme.of(context).textTheme.titleMedium),
              const SizedBox(height: 4),
              Text(subtitle, style: Theme.of(context).textTheme.bodySmall),
            ],
          ),
        ),
      ),
    );
  }
}
