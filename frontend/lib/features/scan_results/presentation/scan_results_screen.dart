import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class ScanResultsScreen extends ConsumerWidget {
  const ScanResultsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final result = ref.watch(latestScanResultProvider);
    if (result == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Scan Results')),
        body: EmptyStateView(
          icon: Icons.assessment_outlined,
          title: 'No scan result selected',
          subtitle: 'Run a URL, Message, or Screenshot scan to view a full risk assessment.',
          action: FilledButton(
            onPressed: () => context.go('/dashboard'),
            child: const Text('Go to Overview'),
          ),
        ),
      );
    }

    final theme = Theme.of(context);
    final ts = DateFormat('MMM d, y • HH:mm').format(result.analyzedAt.toLocal());

    return Scaffold(
      appBar: AppBar(
        title: const Text('Risk Assessment'),
        actions: [
          IconButton(
            tooltip: 'Copy privacy-safe summary',
            onPressed: () {
              final safeText =
                  'KSHITIJ.V Assessment (${result.scanType.toUpperCase()})\n'
                  'Risk: ${AppTokens.riskDisplayLabel(result.riskLevel)} (Index ${result.riskScore}/100)\n'
                  'Summary: ${result.summary}\n'
                  'Note: ${result.disclaimer}';
              Clipboard.setData(ClipboardData(text: safeText));
              ScaffoldMessenger.of(context).showSnackBar(
                const SnackBar(content: Text('Privacy-safe summary copied to clipboard.')),
              );
            },
            icon: const Icon(Icons.share_outlined),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 880),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (result.isOffline) ...[
                  const OfflineBanner(
                    message:
                        'OFFLINE LOCAL RESULT — Generated on-device without live backend or CrowdShield threat intelligence.',
                  ),
                  const SizedBox(height: 14),
                ],
                if (result.promptInjectionDetected) ...[
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: AppTokens.riskCritical.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(AppTokens.rMd),
                      border: Border.all(
                        color: AppTokens.riskCritical.withValues(alpha: 0.45),
                      ),
                    ),
                    child: const Row(
                      children: [
                        Icon(Icons.shield_rounded, color: AppTokens.riskCritical),
                        SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            'Prompt-injection style instructions were detected inside this untrusted message and safely ignored.',
                            style: TextStyle(
                              color: AppTokens.riskCritical,
                              fontWeight: FontWeight.w600,
                              fontSize: 13,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 14),
                ],

                // Score & Summary Header Card
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: LayoutBuilder(
                      builder: (context, c) {
                        final stacked = c.maxWidth < 560;
                        final gauge = RiskGauge(
                          score: result.riskScore,
                          riskLevel: result.riskLevel,
                        );
                        final info = Column(
                          crossAxisAlignment: stacked
                              ? CrossAxisAlignment.center
                              : CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 8,
                              runSpacing: 8,
                              alignment: stacked
                                  ? WrapAlignment.center
                                  : WrapAlignment.start,
                              children: [
                                RiskBadge(level: result.riskLevel),
                                Chip(label: Text(result.scanType.toUpperCase())),
                                Chip(label: Text(result.analysisMode.toUpperCase())),
                              ],
                            ),
                            const SizedBox(height: 14),
                            Text(
                              result.summary,
                              style: theme.textTheme.bodyLarge,
                              textAlign: stacked ? TextAlign.center : TextAlign.start,
                            ),
                            const SizedBox(height: 10),
                            Text(
                              'Analyzed $ts • Engine: ${result.provider}',
                              style: theme.textTheme.bodySmall,
                            ),
                          ],
                        );
                        if (stacked) {
                          return Column(
                            children: [gauge, const SizedBox(height: 18), info],
                          );
                        }
                        return Row(
                          children: [
                            gauge,
                            const SizedBox(width: 24),
                            Expanded(child: info),
                          ],
                        );
                      },
                    ),
                  ),
                ),

                if (result.defangedUrl != null) ...[
                  const SizedBox(height: 14),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Defanged Non-Clickable URL',
                              style: theme.textTheme.titleSmall),
                          const SizedBox(height: 6),
                          SelectableText(
                            result.defangedUrl!,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              color: AppTokens.cyberCyan,
                              fontSize: 13,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                // CrowdShield Read-only Match Banner
                if (result.crowdShieldMatch != null &&
                    result.crowdShieldMatch!.status == 'matched') ...[
                  const SizedBox(height: 14),
                  Card(
                    color: AppTokens.crowdIndigo.withValues(alpha: 0.14),
                    child: Padding(
                      padding: const EdgeInsets.all(18),
                      child: Row(
                        children: [
                          const Icon(Icons.hub_rounded, color: AppTokens.crowdIndigo),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  'CrowdShield Corroborated Match (${result.crowdShieldMatch!.distinctUsers} users)',
                                  style: theme.textTheme.titleSmall,
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  result.crowdShieldMatch!.note ??
                                      'Observed encounter reported independently by multiple users (not definitive proof).',
                                  style: theme.textTheme.bodySmall,
                                ),
                              ],
                            ),
                          ),
                          TextButton(
                            onPressed: () => context.go('/crowdshield'),
                            child: const Text('Explore'),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                // Scam DNA Tactics
                if (result.detectedTactics.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Scam DNA — Detected Tactics',
                              style: theme.textTheme.titleMedium),
                          const SizedBox(height: 12),
                          ...result.detectedTactics.map(
                            (t) => Padding(
                              padding: const EdgeInsets.only(bottom: 12),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Icon(Icons.psychology_rounded,
                                      size: 20, color: AppTokens.riskColor(t.severity)),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text('${t.name} (${t.severity})',
                                            style: const TextStyle(fontWeight: FontWeight.w700)),
                                        Text(t.explanation, style: theme.textTheme.bodySmall),
                                      ],
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                // Evidence Items
                if (result.evidence.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Evidence & Detected Indicators',
                              style: theme.textTheme.titleMedium),
                          const SizedBox(height: 12),
                          ...result.evidence.map(
                            (ev) => Container(
                              margin: const EdgeInsets.only(bottom: 10),
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: AppTokens.electricBlue.withValues(alpha: 0.08),
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(
                                  color: AppTokens.electricBlue.withValues(alpha: 0.25),
                                ),
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    ev.text,
                                    style: const TextStyle(
                                      fontFamily: 'monospace',
                                      fontWeight: FontWeight.w700,
                                      color: AppTokens.cyberCyan,
                                    ),
                                  ),
                                  const SizedBox(height: 4),
                                  Text(ev.reason, style: theme.textTheme.bodySmall),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                // Recommended Actions
                if (result.recommendedActions.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Recommended Precautions',
                              style: theme.textTheme.titleMedium),
                          const SizedBox(height: 10),
                          ...result.recommendedActions.map(
                            (a) => Padding(
                              padding: const EdgeInsets.only(bottom: 8),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  const Icon(Icons.check_circle_outline_rounded,
                                      size: 18, color: AppTokens.riskLow),
                                  const SizedBox(width: 10),
                                  Expanded(child: Text(a, style: theme.textTheme.bodyMedium)),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                const SizedBox(height: 16),
                // Non-guarantee disclaimer
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppTokens.riskUnknown.withValues(alpha: 0.1),
                    borderRadius: BorderRadius.circular(AppTokens.rMd),
                  ),
                  child: Text(
                    result.disclaimer,
                    style: theme.textTheme.bodySmall,
                    textAlign: TextAlign.center,
                  ),
                ),

                if (result.scanType == 'message' && result.originalSnippet != null && !result.isOffline) ...[
                  const SizedBox(height: 14),
                  OutlinedButton.icon(
                    onPressed: () => context.go('/crowdshield/report'),
                    icon: const Icon(Icons.hub_outlined),
                    label: const Text('Report Anonymized Pattern to CrowdShield'),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
