import 'package:kshitij_v_backend/services/crowdshield/fingerprint.dart';
import 'package:kshitij_v_backend/services/crowdshield/privacy.dart';

const double defaultSimilarityThreshold = 0.72;
const double minChar4gramJaccard = 0.50;
const double minWordJaccard = 0.45;
const double weightChar4gram = 0.45;
const double weightWord = 0.40;
const double weightTactic = 0.15;
const int maxWordFeatures = 128;
const int maxChar4gramFeatures = 256;

/// Fully opaque, privacy-preserving representation safe to persist in Supabase.
/// Contains NO readable raw text and NO readable scrubbed text.
class PreparedCrowdShieldPayload {
  const PreparedCrowdShieldPayload({
    required this.hmacKeyVersion,
    required this.exactFingerprint,
    required this.templateSignature,
    required this.featureHashes,
    required this.tacticSignature,
    required this.similarityEligible,
    this.ineligibleReason,
  });

  final int hmacKeyVersion;
  final String exactFingerprint;
  final String templateSignature;
  final List<String> featureHashes;
  final List<String> tacticSignature;
  final bool similarityEligible;
  final String? ineligibleReason;
}

class SimilarityScoreBreakdown {
  const SimilarityScoreBreakdown({
    required this.templateHmacMatch,
    required this.wordJaccard,
    required this.char4gramJaccard,
    required this.tacticJaccard,
    required this.compositeScore,
    required this.matched,
  });

  final bool templateHmacMatch;
  final double wordJaccard;
  final double char4gramJaccard;
  final double tacticJaccard;
  final double compositeScore;
  final bool matched;
}

Set<String> _extractChar4grams(String contentOnlyText) {
  final compact = contentOnlyText.trim();
  if (compact.length < 4) return {};
  final grams = <String>{};
  for (var i = 0; i <= compact.length - 4; i++) {
    grams.add(compact.substring(i, i + 4));
  }
  return grams;
}

double _jaccard(Set<String> a, Set<String> b) {
  if (a.isEmpty && b.isEmpty) return 0.0;
  final intersection = a.intersection(b).length;
  final union = a.union(b).length;
  return union == 0 ? 0.0 : intersection / union;
}

PreparedCrowdShieldPayload buildOpaquePayload(
  String message, {
  required List<String> tacticNames,
  required String riskLevel,
  required String secret,
  required int keyVersion,
}) {
  final canonicalExact = canonicalizeExactText(message);
  final exactFp = computeExactFingerprint(
    canonicalExact,
    secret: secret,
    keyVersion: keyVersion,
  );
  final scrubbed = scrubTextForSimilarity(message, riskLevel: riskLevel);
  final sortedTactics = tacticNames
      .map((t) => t.trim())
      .where((t) => t.isNotEmpty)
      .toSet()
      .toList()
    ..sort();

  if (!scrubbed.similarityEligible) {
    final opaqueTpl = computeTemplateHmac(
      'ineligible:$exactFp',
      secret: secret,
      keyVersion: keyVersion,
    );
    return PreparedCrowdShieldPayload(
      hmacKeyVersion: keyVersion,
      exactFingerprint: exactFp,
      templateSignature: opaqueTpl,
      featureHashes: const [],
      tacticSignature: sortedTactics,
      similarityEligible: false,
      ineligibleReason: scrubbed.ineligibleReason,
    );
  }

  final opaqueTpl = computeTemplateHmac(
    scrubbed.scrubbedText,
    secret: secret,
    keyVersion: keyVersion,
  );
  final wordHashes = (scrubbed.contentTokens
          .map((tok) => computeFeatureHmac('w', tok, secret: secret, keyVersion: keyVersion))
          .toList()
        ..sort())
      .take(maxWordFeatures)
      .toList();

  final gramHashes = (_extractChar4grams(scrubbed.contentOnlyText)
          .map((g) => computeFeatureHmac('g', g, secret: secret, keyVersion: keyVersion))
          .toList()
        ..sort())
      .take(maxChar4gramFeatures)
      .toList();

  final features = {...wordHashes, ...gramHashes}.toList()..sort();

  return PreparedCrowdShieldPayload(
    hmacKeyVersion: keyVersion,
    exactFingerprint: exactFp,
    templateSignature: opaqueTpl,
    featureHashes: features,
    tacticSignature: sortedTactics,
    similarityEligible: true,
  );
}

SimilarityScoreBreakdown scoreSimilarity(
  PreparedCrowdShieldPayload query, {
  required String candidateTemplateSignature,
  required List<String> candidateFeatureHashes,
  required List<String> candidateTactics,
  double threshold = defaultSimilarityThreshold,
}) {
  if (!query.similarityEligible || candidateFeatureHashes.isEmpty) {
    return const SimilarityScoreBreakdown(
      templateHmacMatch: false,
      wordJaccard: 0.0,
      char4gramJaccard: 0.0,
      tacticJaccard: 0.0,
      compositeScore: 0.0,
      matched: false,
    );
  }

  if (digestsEqual(query.templateSignature, candidateTemplateSignature)) {
    return const SimilarityScoreBreakdown(
      templateHmacMatch: true,
      wordJaccard: 1.0,
      char4gramJaccard: 1.0,
      tacticJaccard: 1.0,
      compositeScore: 1.0,
      matched: true,
    );
  }

  final qWords = query.featureHashes.where((h) => h.startsWith('w:')).toSet();
  final qGrams = query.featureHashes.where((h) => h.startsWith('g:')).toSet();
  final cWords = candidateFeatureHashes.where((h) => h.startsWith('w:')).toSet();
  final cGrams = candidateFeatureHashes.where((h) => h.startsWith('g:')).toSet();

  if (qWords.isEmpty || cWords.isEmpty || qGrams.isEmpty || cGrams.isEmpty) {
    return const SimilarityScoreBreakdown(
      templateHmacMatch: false,
      wordJaccard: 0.0,
      char4gramJaccard: 0.0,
      tacticJaccard: 0.0,
      compositeScore: 0.0,
      matched: false,
    );
  }

  final wordSim = _jaccard(qWords, cWords);
  final gramSim = _jaccard(qGrams, cGrams);
  final qTac = query.tacticSignature.toSet();
  final cTac = candidateTactics.map((t) => t.trim()).where((t) => t.isNotEmpty).toSet();
  final tacSim = _jaccard(qTac, cTac);

  final composite =
      weightChar4gram * gramSim + weightWord * wordSim + weightTactic * tacSim;
  final hasTacOverlap = qTac.isEmpty || cTac.isEmpty || qTac.intersection(cTac).isNotEmpty;

  final matched = hasTacOverlap &&
      composite >= threshold &&
      gramSim >= minChar4gramJaccard &&
      wordSim >= minWordJaccard;

  return SimilarityScoreBreakdown(
    templateHmacMatch: false,
    wordJaccard: double.parse(wordSim.toStringAsFixed(4)),
    char4gramJaccard: double.parse(gramSim.toStringAsFixed(4)),
    tacticJaccard: double.parse(tacSim.toStringAsFixed(4)),
    compositeScore: double.parse(composite.toStringAsFixed(4)),
    matched: matched,
  );
}
