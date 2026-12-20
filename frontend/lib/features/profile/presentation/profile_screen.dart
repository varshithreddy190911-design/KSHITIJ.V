import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';

class ProfileScreen extends ConsumerStatefulWidget {
  const ProfileScreen({super.key});

  @override
  ConsumerState<ProfileScreen> createState() => _ProfileScreenState();
}

class _ProfileScreenState extends ConsumerState<ProfileScreen> {
  final _nameCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _nameCtrl.text = ref.read(privacyPrefsProvider).displayName;
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authProvider);
    final prefs = ref.watch(privacyPrefsProvider);

    return Scaffold(
      appBar: AppBar(title: const Text('Profile & Account')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 680),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Row(
                      children: [
                        CircleAvatar(
                          radius: 28,
                          backgroundColor: AppTokens.electricBlue.withValues(alpha: 0.2),
                          child: const Icon(Icons.person_rounded,
                              size: 30, color: AppTokens.cyberCyan),
                        ),
                        const SizedBox(width: 16),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                auth.isAuthenticated
                                    ? (auth.email ?? 'Authenticated User')
                                    : 'Guest Mode (Local)',
                                style: Theme.of(context).textTheme.titleMedium,
                              ),
                              Text(
                                auth.isAuthenticated
                                    ? 'Signed in with Supabase Auth'
                                    : 'Sign in to contribute to CrowdShield and sync account preferences.',
                                style: Theme.of(context).textTheme.bodySmall,
                              ),
                            ],
                          ),
                        ),
                        if (auth.isAuthenticated)
                          OutlinedButton(
                            onPressed: () async {
                              await ref.read(authProvider.notifier).signOut();
                              if (context.mounted) context.go('/dashboard');
                            },
                            child: const Text('Sign Out'),
                          )
                        else
                          FilledButton(
                            onPressed: () => context.push('/login'),
                            child: const Text('Sign In'),
                          ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text('Preferences', style: Theme.of(context).textTheme.titleMedium),
                        const SizedBox(height: 14),
                        TextField(
                          controller: _nameCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Display name (local greeting)',
                            prefixIcon: Icon(Icons.badge_outlined),
                          ),
                        ),
                        const SizedBox(height: 14),
                        DropdownButtonFormField<String>(
                          initialValue: prefs.language,
                          decoration: const InputDecoration(labelText: 'Preferred language'),
                          items: const [
                            DropdownMenuItem(value: 'en', child: Text('English')),
                            DropdownMenuItem(value: 'hi', child: Text('Hindi')),
                            DropdownMenuItem(value: 'te', child: Text('Telugu')),
                          ],
                          onChanged: (v) =>
                              ref.read(privacyPrefsProvider.notifier).setLanguage(v ?? 'en'),
                        ),
                        const SizedBox(height: 16),
                        FilledButton(
                          onPressed: () async {
                            await ref
                                .read(privacyPrefsProvider.notifier)
                                .setDisplayName(_nameCtrl.text);
                            if (context.mounted) {
                              ScaffoldMessenger.of(context).showSnackBar(
                                const SnackBar(content: Text('Profile preferences saved.')),
                              );
                            }
                          },
                          child: const Text('Save Preferences'),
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
