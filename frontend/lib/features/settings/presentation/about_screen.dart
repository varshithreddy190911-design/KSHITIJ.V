import 'package:flutter/material.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class AboutScreen extends StatelessWidget {
  const AboutScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('About KSHITIJ.V')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 720),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(26),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const KshitijBrandLogo(size: 46),
                    const SizedBox(height: 20),
                    Text(
                      'Version ${AppConfig.version} • Dart Frog + Flutter Architecture',
                      style: const TextStyle(color: AppTokens.cyberCyan, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 14),
                    Text(
                      'KSHITIJ.V is an AI-assisted phishing detection, scam analysis, and privacy-preserving community intelligence platform rebuilt natively with a Dart Frog backend, Flutter Material 3 frontend, and Supabase PostgreSQL with Row Level Security.',
                      style: Theme.of(context).textTheme.bodyLarge,
                    ),
                    const SizedBox(height: 16),
                    const Text('Core Security Guarantees',
                        style: TextStyle(fontWeight: FontWeight.w700, fontSize: 15)),
                    const SizedBox(height: 8),
                    const Text(
                      '• Zero-Fetch URL Analysis: never visits, redirects, or resolves user-submitted URLs.\n'
                      '• Zero-Persistence Screenshots: validated in memory, processed locally via stdin/stdout OCR, and wiped immediately.\n'
                      '• Privacy-First CrowdShield: opaque server-side keyed HMAC-SHA256 digests with a strict >= 2 distinct-user corroboration threshold.\n'
                      '• Honest Risk Scores: heuristic assessments never claim 100% safety.',
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
