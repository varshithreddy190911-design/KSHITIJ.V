import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kshitij_v/app/app.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Initialize Supabase Auth ONLY if public URL and publishable key are supplied.
  // Never pass service-role keys or backend secrets to Flutter!
  if (AppConfig.hasSupabaseConfig) {
    try {
      await Supabase.initialize(
        url: AppConfig.supabaseUrl,
        publishableKey: AppConfig.supabasePublishableKey,
      );
    } catch (_) {
      // Allow graceful degraded startup when offline or misconfigured.
    }
  }

  runApp(const ProviderScope(child: KshitijVApp()));
}
