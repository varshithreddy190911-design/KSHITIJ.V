import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:url_launcher/url_launcher.dart';

class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isDark = ref.watch(themeModeProvider) == ThemeMode.dark;
    final prefs = ref.watch(privacyPrefsProvider);
    final health = ref.watch(healthStatusProvider).valueOrNull;

    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 740),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Card(
                  child: Column(
                    children: [
                      SwitchListTile(
                        title: const Text('Dark Midnight Theme'),
                        subtitle: const Text('Toggle between dark SOC and light fintech themes.'),
                        value: isDark,
                        onChanged: (_) => ref.read(themeModeProvider.notifier).toggle(),
                      ),
                      const Divider(height: 1),
                      SwitchListTile(
                        title: const Text('Prefer Offline Heuristic Mode'),
                        subtitle: const Text('Run URL and Message scans strictly on-device.'),
                        value: prefs.offlineModePreferred,
                        onChanged: (v) =>
                            ref.read(privacyPrefsProvider.notifier).setOfflineModePreferred(v),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Column(
                    children: [
                      ListTile(
                        leading: const Icon(Icons.privacy_tip_outlined, color: AppTokens.cyberCyan),
                        title: const Text('Privacy & Consent Controls'),
                        subtitle: const Text('Manage history opt-in and delete CrowdShield reports.'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => context.push('/privacy'),
                      ),
                      const Divider(height: 1),
                      ListTile(
                        leading: const Icon(Icons.person_outline_rounded, color: AppTokens.electricBlue),
                        title: const Text('Account & Profile'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => context.push('/profile'),
                      ),
                      const Divider(height: 1),
                      ListTile(
                        leading: const Icon(Icons.info_outline_rounded),
                        title: const Text('About KSHITIJ.V'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => context.push('/about'),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(18),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('System Subsystems', style: Theme.of(context).textTheme.titleMedium),
                        const SizedBox(height: 8),
                        Text('API Endpoint: ${AppConfig.apiBaseUrl}',
                            style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
                        const SizedBox(height: 6),
                        Text(
                          health == null || !health.isOnline
                              ? 'Status: Offline (local analyzers ready)'
                              : 'API: ${health.apiStatus} • Scanner: ${health.aiScanner} • URL: ${health.urlIntelligence} • OCR: ${health.screenshotOcr} • CrowdShield: ${health.crowdShield}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(18),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Official India Cybercrime Helplines',
                            style: Theme.of(context).textTheme.titleMedium),
                        const SizedBox(height: 8),
                        ...AppConfig.indiaResources.map(
                          (r) => ListTile(
                            contentPadding: EdgeInsets.zero,
                            title: Text(r.name),
                            subtitle: Text(r.detail),
                            trailing: TextButton(
                              onPressed: () => launchUrl(Uri.parse(r.url)),
                              child: Text(r.label),
                            ),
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
      ),
    );
  }
}
