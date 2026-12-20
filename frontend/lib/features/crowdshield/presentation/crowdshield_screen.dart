import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/models/models.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class CrowdShieldScreen extends ConsumerWidget {
  const CrowdShieldScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final statsAsync = ref.watch(crowdShieldStatsProvider);
    final clustersAsync = ref.watch(crowdShieldClustersProvider);
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(
        title: const Text('CrowdShield'),
        actions: [
          IconButton(
            tooltip: 'Refresh community intelligence',
            onPressed: () {
              ref.invalidate(crowdShieldStatsProvider);
              ref.invalidate(crowdShieldClustersProvider);
            },
            icon: const Icon(Icons.refresh_rounded),
          ),
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: () => context.push('/crowdshield/report'),
              icon: const Icon(Icons.add_moderator_rounded, size: 17),
              label: const Text('Report'),
            ),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () async {
          ref.invalidate(crowdShieldStatsProvider);
          ref.invalidate(crowdShieldClustersProvider);
        },
        child: SingleChildScrollView(
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.all(20),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1080),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // Distinct CrowdShield Identity Hero
                  Container(
                    padding: const EdgeInsets.all(24),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(AppTokens.rXl),
                      gradient: const LinearGradient(
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                        colors: [Color(0xFF1E1B4B), Color(0xFF0F172A)],
                      ),
                      border: Border.all(
                        color: AppTokens.crowdIndigo.withValues(alpha: 0.45),
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Row(
                          children: [
                            Icon(Icons.hub_rounded, color: AppTokens.cyberCyan, size: 22),
                            SizedBox(width: 8),
                            Text(
                              'CROWDSHIELD — COMMUNITY INTELLIGENCE',
                              style: TextStyle(
                                color: AppTokens.cyberCyan,
                                fontSize: 11.5,
                                fontWeight: FontWeight.w800,
                                letterSpacing: 1.2,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        const Text(
                          'Zero Raw Messages. Zero Screenshots. Zero Identities Exposed.',
                          style: TextStyle(
                            color: Colors.white,
                            fontSize: 21,
                            fontWeight: FontWeight.w800,
                            height: 1.25,
                          ),
                        ),
                        const SizedBox(height: 8),
                        const Text(
                          'Patterns become publicly visible ONLY after independent corroboration by at least 2 distinct authenticated users using server-side keyed HMAC signatures. Observed encounters are NOT definitive proof of fraud.',
                          style: TextStyle(color: Color(0xFFCBD5E1), fontSize: 13),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 18),

                  statsAsync.when(
                    loading: () => const LoadingStateView(
                      label: 'Loading k-anonymous CrowdShield stats...',
                    ),
                    error: (err, _) => Card(
                      child: Padding(
                        padding: const EdgeInsets.all(20),
                        child: ErrorStateView(
                          message:
                              'CrowdShield backend is offline or not configured. Configure SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and CROWDSHIELD_HMAC_SECRET on the Dart backend to enable live community intelligence.',
                          onRetry: () => ref.invalidate(crowdShieldStatsProvider),
                        ),
                      ),
                    ),
                    data: (stats) => Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        LayoutBuilder(
                          builder: (context, c) {
                            final cols = c.maxWidth >= 900
                                ? 4
                                : c.maxWidth >= 480
                                    ? 2
                                    : 1;
                            final tileW = (c.maxWidth - (cols - 1) * 12) / cols;
                            return Wrap(
                              spacing: 12,
                              runSpacing: 12,
                              children: [
                                SizedBox(
                                  width: tileW,
                                  child: _ImpactTile(
                                    label: 'Corroborated Patterns',
                                    value: '${stats.activePatterns}',
                                    icon: Icons.pattern_rounded,
                                    accent: AppTokens.cyberCyan,
                                  ),
                                ),
                                SizedBox(
                                  width: tileW,
                                  child: _ImpactTile(
                                    label: 'Total Reports',
                                    value: '${stats.totalReports}',
                                    icon: Icons.flag_outlined,
                                    accent: AppTokens.electricBlue,
                                  ),
                                ),
                                SizedBox(
                                  width: tileW,
                                  child: _ImpactTile(
                                    label: 'Distinct Contributors',
                                    value: '${stats.distinctContributors}',
                                    icon: Icons.groups_outlined,
                                    accent: AppTokens.crowdIndigo,
                                  ),
                                ),
                                SizedBox(
                                  width: tileW,
                                  child: _ImpactTile(
                                    label: 'Privacy Floor',
                                    value: '>= ${stats.minDistinctUsersThreshold} users',
                                    icon: Icons.lock_outline_rounded,
                                    accent: AppTokens.riskLow,
                                  ),
                                ),
                              ],
                            );
                          },
                        ),
                        const SizedBox(height: 16),
                        Card(
                          child: Padding(
                            padding: const EdgeInsets.all(20),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text('Community Impact Metrics',
                                    style: theme.textTheme.titleMedium),
                                const SizedBox(height: 4),
                                Text(
                                  'Individual metrics remain suppressed until at least 2 distinct users answer that question.',
                                  style: theme.textTheme.bodySmall,
                                ),
                                const SizedBox(height: 12),
                                _ImpactMetricRow('Warning was helpful', stats.impact.warningHelpful),
                                _ImpactMetricRow('Helped recognize a scam', stats.impact.helpedRecognizeScam),
                                _ImpactMetricRow('Avoided suspicious action', stats.impact.avoidedSuspiciousAction),
                              ],
                            ),
                          ),
                        ),
                        if (stats.topTactics.isNotEmpty) ...[
                          const SizedBox(height: 18),
                          Card(
                            child: Padding(
                              padding: const EdgeInsets.all(20),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text('Observed Scam Tactic Distribution',
                                      style: theme.textTheme.titleMedium),
                                  const SizedBox(height: 16),
                                  SizedBox(
                                    height: 200,
                                    child: BarChart(
                                      BarChartData(
                                        borderData: FlBorderData(show: false),
                                        gridData: const FlGridData(show: false),
                                        titlesData: FlTitlesData(
                                          topTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                          rightTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                          leftTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                          bottomTitles: AxisTitles(
                                            sideTitles: SideTitles(
                                              showTitles: true,
                                              getTitlesWidget: (val, _) {
                                                final idx = val.toInt();
                                                if (idx < 0 || idx >= stats.topTactics.length) {
                                                  return const SizedBox.shrink();
                                                }
                                                final name = stats.topTactics[idx].tactic;
                                                return Padding(
                                                  padding: const EdgeInsets.only(top: 6),
                                                  child: Text(
                                                    name.length > 10 ? '${name.substring(0, 9)}…' : name,
                                                    style: const TextStyle(fontSize: 10),
                                                  ),
                                                );
                                              },
                                            ),
                                          ),
                                        ),
                                        barGroups: List.generate(
                                          stats.topTactics.take(6).length,
                                          (i) => BarChartGroupData(
                                            x: i,
                                            barRods: [
                                              BarChartRodData(
                                                toY: stats.topTactics[i].patternCount.toDouble(),
                                                width: 22,
                                                borderRadius: BorderRadius.circular(6),
                                                color: AppTokens.cyberCyan,
                                              ),
                                            ],
                                          ),
                                        ),
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),

                  const SizedBox(height: 22),
                  Text('Corroborated Scam Patterns (>= 2 Distinct Users)',
                      style: theme.textTheme.titleLarge),
                  const SizedBox(height: 12),

                  clustersAsync.when(
                    loading: () => const LoadingStateView(label: 'Fetching patterns...'),
                    error: (_, __) => const Card(
                      child: Padding(
                        padding: EdgeInsets.all(20),
                        child: Text(
                          'Live CrowdShield patterns could not be loaded right now. We never display fabricated threat intelligence.',
                        ),
                      ),
                    ),
                    data: (items) {
                      if (items.isEmpty) {
                        return const Card(
                          child: EmptyStateView(
                            icon: Icons.verified_user_outlined,
                            title: 'No corroborated patterns yet',
                            subtitle:
                                'Once at least 2 independent users report the same anonymized scam pattern, it appears here without exposing any raw text or identity.',
                          ),
                        );
                      }
                      return Column(
                        children: items
                            .map((c) => Padding(
                                  padding: const EdgeInsets.only(bottom: 12),
                                  child: _ClusterCard(cluster: c),
                                ))
                            .toList(),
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

class _ImpactTile extends StatelessWidget {
  const _ImpactTile({
    required this.label,
    required this.value,
    required this.icon,
    required this.accent,
  });

  final String label;
  final String value;
  final IconData icon;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 240,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            children: [
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Icon(icon, color: accent, size: 22),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(value,
                        style: Theme.of(context)
                            .textTheme
                            .titleLarge
                            ?.copyWith(fontWeight: FontWeight.w800)),
                    Text(label, style: Theme.of(context).textTheme.bodySmall),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ClusterCard extends StatelessWidget {
  const _ClusterCard({required this.cluster});
  final CrowdShieldCluster cluster;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: InkWell(
        borderRadius: BorderRadius.circular(AppTokens.rLg),
        onTap: () => context.push('/crowdshield/pattern', extra: cluster),
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Text(
                    cluster.scamCategory.replaceAll('_', ' ').toUpperCase(),
                    style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 13.5),
                  ),
                  RiskBadge(level: cluster.riskLevel, compact: true),
                ],
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: cluster.tacticNames
                    .map((t) => Chip(label: Text(t, style: const TextStyle(fontSize: 11))))
                    .toList(),
              ),
              const SizedBox(height: 10),
              Text(
                '${cluster.distinctUsers} distinct users • ${cluster.totalReports} total observed reports',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ImpactMetricRow extends StatelessWidget {
  const _ImpactMetricRow(this.label, this.metric);

  final String label;
  final ImpactMetric metric;

  @override
  Widget build(BuildContext context) {
    final suppressed = metric.suppressed || metric.percentage == null;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        children: [
          Expanded(
            child: Text(label, style: Theme.of(context).textTheme.bodyMedium),
          ),
          const SizedBox(width: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
            decoration: BoxDecoration(
              color: (suppressed ? AppTokens.riskUnknown : AppTokens.riskLow)
                  .withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(999),
            ),
            child: Text(
              suppressed
                  ? 'Suppressed (< 2 answers)'
                  : '${metric.percentage!.toStringAsFixed(1)}% Yes (${metric.answeredCount} answers)',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: suppressed ? AppTokens.riskUnknown : AppTokens.riskLow,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
