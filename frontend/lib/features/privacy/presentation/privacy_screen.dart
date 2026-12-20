import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';

class PrivacyScreen extends ConsumerStatefulWidget {
  const PrivacyScreen({super.key});

  @override
  ConsumerState<PrivacyScreen> createState() => _PrivacyScreenState();
}

class _PrivacyScreenState extends ConsumerState<PrivacyScreen> {
  bool _deleting = false;
  String? _statusMsg;

  Future<void> _deleteContributions() async {
    final auth = ref.read(authProvider);
    if (!auth.isAuthenticated || auth.accessToken == null) {
      context.push('/login');
      return;
    }
    setState(() {
      _deleting = true;
      _statusMsg = null;
    });
    try {
      final res = await ref
          .read(apiClientProvider)
          .deleteMyCrowdShieldContributions(accessToken: auth.accessToken!);
      setState(() => _statusMsg =
          'Deleted ${res['reports_deleted'] ?? 0} reports and ${res['feedback_deleted'] ?? 0} feedback items.');
      ref.invalidate(crowdShieldStatsProvider);
      ref.invalidate(crowdShieldClustersProvider);
    } catch (e) {
      setState(() => _statusMsg = e.toString());
    } finally {
      if (mounted) setState(() => _deleting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final prefs = ref.watch(privacyPrefsProvider);
    return Scaffold(
      appBar: AppBar(title: const Text('Privacy & Consent')),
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
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Zero Raw Messages. Zero Screenshots. Zero Identities Exposed.',
                          style: TextStyle(
                            color: AppTokens.cyberCyan,
                            fontWeight: FontWeight.w800,
                            fontSize: 15,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          '• Submitted URLs are never opened, fetched, or DNS-resolved.\n'
                          '• Screenshots are processed in memory and immediately zeroed/discarded.\n'
                          '• CrowdShield stores only opaque server-keyed HMAC signatures and enforces >= 2 distinct users before public visibility.\n'
                          '• Risk assessments never guarantee 100% safety.',
                          style: Theme.of(context).textTheme.bodyMedium,
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Column(
                    children: [
                      SwitchListTile(
                        title: const Text('Default: Save minimal scan history'),
                        subtitle: const Text('Off by default. Raw text and images are never saved locally.'),
                        value: prefs.saveHistoryDefault,
                        onChanged: (v) =>
                            ref.read(privacyPrefsProvider.notifier).setSaveHistoryDefault(v),
                      ),
                      const Divider(height: 1),
                      SwitchListTile(
                        title: const Text('Default: Offer CrowdShield opt-in'),
                        subtitle: const Text('Always requires explicit confirmation before contributing.'),
                        value: prefs.crowdShieldOptIn,
                        onChanged: (v) =>
                            ref.read(privacyPrefsProvider.notifier).setCrowdShieldOptIn(v),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Manage Your Data', style: Theme.of(context).textTheme.titleMedium),
                        const SizedBox(height: 12),
                        OutlinedButton.icon(
                          onPressed: _deleting ? null : _deleteContributions,
                          icon: const Icon(Icons.delete_forever_outlined,
                              color: AppTokens.riskCritical),
                          label: Text(_deleting
                              ? 'Deleting contributions...'
                              : 'Delete My CrowdShield Contributions'),
                        ),
                        if (_statusMsg != null) ...[
                          const SizedBox(height: 10),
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
