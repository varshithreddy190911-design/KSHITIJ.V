import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/models/models.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class CrowdShieldPatternDetailScreen extends ConsumerStatefulWidget {
  const CrowdShieldPatternDetailScreen({super.key, this.cluster});
  final CrowdShieldCluster? cluster;

  @override
  ConsumerState<CrowdShieldPatternDetailScreen> createState() =>
      _CrowdShieldPatternDetailScreenState();
}

class _CrowdShieldPatternDetailScreenState
    extends ConsumerState<CrowdShieldPatternDetailScreen> {
  bool _submitting = false;
  String? _statusMsg;

  Future<void> _sendFeedback(bool helpful) async {
    final c = widget.cluster;
    final auth = ref.read(authProvider);
    if (c == null) return;
    if (!auth.isAuthenticated || auth.accessToken == null) {
      context.push('/login');
      return;
    }
    setState(() {
      _submitting = true;
      _statusMsg = null;
    });
    try {
      await ref.read(apiClientProvider).submitCrowdShieldFeedback(
            clusterId: c.clusterId,
            accessToken: auth.accessToken!,
            warningHelpful: helpful,
            helpedRecognizeScam: helpful,
          );
      setState(() => _statusMsg = 'Thank you! Your deduplicated impact feedback was recorded.');
    } catch (e) {
      setState(() => _statusMsg = e.toString());
    } finally {
      if (mounted) setState(() => _submitting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.cluster;
    if (c == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Pattern Details')),
        body: EmptyStateView(
          icon: Icons.hub_outlined,
          title: 'Pattern unavailable',
          subtitle: 'Select a corroborated pattern from the CrowdShield overview.',
          action: FilledButton(
            onPressed: () => context.go('/crowdshield'),
            child: const Text('Back to CrowdShield'),
          ),
        ),
      );
    }

    final firstSeen = DateFormat('MMM d, y').format(c.firstSeenAt.toLocal());
    final lastSeen = DateFormat('MMM d, y').format(c.lastSeenAt.toLocal());

    return Scaffold(
      appBar: AppBar(title: const Text('Community Pattern Detail')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 740),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Text(
                              c.scamCategory.replaceAll('_', ' ').toUpperCase(),
                              style: Theme.of(context).textTheme.headlineSmall,
                            ),
                            RiskBadge(level: c.riskLevel),
                          ],
                        ),
                        const SizedBox(height: 12),
                        Text(
                          'Corroborated by ${c.distinctUsers} distinct users (${c.totalReports} total observed reports).',
                          style: Theme.of(context).textTheme.bodyLarge,
                        ),
                        const SizedBox(height: 6),
                        Text('First seen: $firstSeen • Last seen: $lastSeen',
                            style: Theme.of(context).textTheme.bodySmall),
                        const SizedBox(height: 16),
                        const Text('Observed Tactics',
                            style: TextStyle(fontWeight: FontWeight.w700)),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: c.tacticNames.map((t) => Chip(label: Text(t))).toList(),
                        ),
                        const SizedBox(height: 16),
                        const Text(
                          'Zero Raw Messages. Zero Screenshots. Zero Identities Exposed. Community reports represent observed encounters and are not definitive legal proof of fraud.',
                          style: TextStyle(fontSize: 12, color: AppTokens.cyberCyan),
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Did this warning help you?',
                            style: Theme.of(context).textTheme.titleMedium),
                        const SizedBox(height: 12),
                        Wrap(
                          spacing: 10,
                          children: [
                            FilledButton.icon(
                              onPressed: _submitting ? null : () => _sendFeedback(true),
                              icon: const Icon(Icons.thumb_up_outlined, size: 18),
                              label: const Text('Yes, helpful'),
                            ),
                            OutlinedButton.icon(
                              onPressed: _submitting ? null : () => _sendFeedback(false),
                              icon: const Icon(Icons.thumb_down_outlined, size: 18),
                              label: const Text('Not helpful'),
                            ),
                          ],
                        ),
                        if (_statusMsg != null) ...[
                          const SizedBox(height: 12),
                          Text(_statusMsg!,
                              style: const TextStyle(color: AppTokens.cyberCyan, fontSize: 13)),
                        ],
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
