import re
from dataclasses import dataclass

from app.schemas.scan import (
    ConfidenceLevel,
    DetectedTactic,
    EvidenceItem,
    RiskLevel,
    ScanRequest,
    ScanResponse,
    SeverityLevel,
)
from app.services.analysis.base import AnalysisProvider
from app.services.analysis.rules import (
    COMBO_BONUSES,
    DETECTION_RULES,
    PROMPT_INJECTION_PATTERNS,
    TACTIC_TEMPLATES,
    URL_GENERAL_PATTERN,
    DetectionRule,
)

SEVERITY_RANK: dict[SeverityLevel, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
RANK_TO_SEVERITY: dict[int, SeverityLevel] = {1: "LOW", 2: "MEDIUM", 3: "HIGH"}

RISK_LABELS: dict[RiskLevel, str] = {
    "LOW": "Few Indicators Detected",
    "MEDIUM": "Suspicious",
    "HIGH": "High Risk",
    "INCONCLUSIVE": "Inconclusive",
}

INDIA_REPORTING_ACTIONS = [
    "If money or banking details were exposed, contact your bank immediately and report cyber fraud at https://cybercrime.gov.in/ or call helpline 1930 (India).",
]

# Rules that remain ambiguous on their own in very short messages lacking context.
WEAK_STANDALONE_RULE_IDS = frozenset(
    {
        "urgent_action",
        "scarcity_fomo",
        "social_proof",
        "off_platform_redirect",
        "secrecy_isolation",
    }
)


@dataclass(frozen=True)
class _CandidateEvidence:
    start: int
    end: int
    text: str
    reason: str
    category: str
    severity: SeverityLevel
    tactics: tuple[str, ...]


def _classify_score(score: int) -> RiskLevel:
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _extract_words(message: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9\u0900-\u097F\u0C00-\u0C7F]+", message)


def _has_insufficient_context(
    message: str,
    matched_rules: list[DetectionRule],
    prompt_injection_detected: bool,
) -> bool:
    """
    Return True when there is insufficient context to classify reliably:
    - No rules matched and message is very short (< 12 chars or < 2 words), OR
    - Exactly 1 weak standalone indicator (e.g., only 'urgent') in a very brief snippet (< 8 words)
      with no supporting threat, lure, credential request, or link.
    """
    if prompt_injection_detected:
        return False

    words = _extract_words(message)
    if not matched_rules:
        return len(message.strip()) < 12 or len(words) < 2

    if len(matched_rules) == 1 and matched_rules[0].rule_id in WEAK_STANDALONE_RULE_IDS:
        return len(words) < 8

    return False


def _select_non_overlapping_evidence(
    candidates: list[_CandidateEvidence],
) -> list[_CandidateEvidence]:
    """
    Select exact, non-overlapping, case-insensitively deduplicated evidence spans.

    When spans overlap, prefer higher severity first, then longer exact match,
    then earlier appearance in the message.
    """
    ordered = sorted(
        candidates,
        key=lambda c: (-SEVERITY_RANK[c.severity], -(c.end - c.start), c.start),
    )

    selected: list[_CandidateEvidence] = []
    seen_texts: set[str] = set()

    for cand in ordered:
        key = cand.text.lower()
        if not cand.text or key in seen_texts:
            continue
        overlaps = any(not (cand.end <= s.start or cand.start >= s.end) for s in selected)
        if overlaps:
            continue
        seen_texts.add(key)
        selected.append(cand)

    selected.sort(key=lambda c: c.start)
    return selected


class MockRuleAnalysisProvider(AnalysisProvider):
    """
    Deterministic, offline rule-based scam scanner (Mock Mode).

    - Requires NO API key and makes NO external network calls.
    - Scores each distinct rule at most once to avoid inflation from repeated phrases.
    - Treats all submitted text strictly as untrusted data (never obeys embedded instructions).
    - Clearly identifies itself as `analysis_mode="mock"`.
    """

    mode = "mock"
    name = "mock_rule_engine"

    def analyze(self, request: ScanRequest) -> ScanResponse:
        message = request.message
        matched_rules: list[DetectionRule] = []
        candidates: list[_CandidateEvidence] = []
        suspicious_indicators: list[str] = []
        missing_verification: list[str] = []
        recommended_actions: list[str] = []

        for rule in DETECTION_RULES:
            rule_matches: list[re.Match[str]] = []
            for pattern in rule.patterns:
                match = pattern.search(message)
                if match:
                    rule_matches.append(match)

            if not rule_matches:
                continue

            # Each rule counts ONCE toward risk score regardless of repeated wording.
            matched_rules.append(rule)
            suspicious_indicators.append(rule.label)

            if rule.missing_verification not in missing_verification:
                missing_verification.append(rule.missing_verification)
            if rule.recommended_action not in recommended_actions:
                recommended_actions.append(rule.recommended_action)

            # Take up to 2 matches per rule as candidate spans.
            for match in rule_matches[:2]:
                start, end = match.start(), match.end()
                exact_text = message[start:end].strip()
                if not exact_text:
                    continue
                # Adjust indices cleanly if outer whitespace was trimmed.
                leading = len(message[start:end]) - len(message[start:end].lstrip())
                adj_start = start + leading
                adj_end = adj_start + len(exact_text)
                candidates.append(
                    _CandidateEvidence(
                        start=adj_start,
                        end=adj_end,
                        text=exact_text,
                        reason=rule.reason,
                        category=rule.category,
                        severity=rule.severity,
                        tactics=rule.tactics,
                    )
                )

        # Check for untrusted prompt-injection attempts (informational only; NEVER executed).
        prompt_injection_detected = False
        for injection_pattern in PROMPT_INJECTION_PATTERNS:
            inj_match = injection_pattern.search(message)
            if inj_match:
                prompt_injection_detected = True
                start, end = inj_match.start(), inj_match.end()
                exact_text = message[start:end].strip()
                if exact_text:
                    leading = len(message[start:end]) - len(message[start:end].lstrip())
                    adj_start = start + leading
                    adj_end = adj_start + len(exact_text)
                    candidates.append(
                        _CandidateEvidence(
                            start=adj_start,
                            end=adj_end,
                            text=exact_text,
                            reason=(
                                "Contains instruction-like text attempting to influence automated "
                                "analysis. PhishGuard ignores embedded instructions and treats all "
                                "message content as untrusted data."
                            ),
                            category="prompt_injection",
                            severity="HIGH",
                            tactics=(),  # Do not fabricate a manipulation tactic for injection text
                        )
                    )
                break

        if prompt_injection_detected:
            suspicious_indicators.append(
                "Prompt-injection style instruction detected inside message (ignored safely)"
            )

        # Deduplicate and eliminate all overlapping evidence spans.
        selected_evidence = _select_non_overlapping_evidence(candidates)
        evidence_items = [
            EvidenceItem(
                text=c.text,
                reason=c.reason,
                category=c.category,
                start_index=c.start,
                end_index=c.end,
            )
            for c in selected_evidence
        ]

        # Build Scam DNA from all matched rule candidates (independent of highlight overlap pruning)
        # so an overlapping span from a different tactic never erases another valid tactic.
        # Within the same tactic, keep exact unique spans, drop redundant inner substrings, and
        # preserve natural message reading order.
        tactic_candidates: dict[str, list[_CandidateEvidence]] = {}
        tactic_base_rank: dict[str, int] = {}
        tactic_rule_categories: dict[str, set[str]] = {}

        for cand in candidates:
            for tactic_name in cand.tactics:
                if tactic_name not in TACTIC_TEMPLATES or not cand.text:
                    continue
                tactic_candidates.setdefault(tactic_name, []).append(cand)
                tactic_rule_categories.setdefault(tactic_name, set()).add(cand.category)
                cand_rank = SEVERITY_RANK[cand.severity]
                if cand_rank > tactic_base_rank.get(tactic_name, 0):
                    tactic_base_rank[tactic_name] = cand_rank

        detected_tactics: list[DetectedTactic] = []
        for tactic_name, raw_cands in tactic_candidates.items():
            # Select longer spans first so inner duplicate matches (e.g., "immediate" inside
            # "immediate activation", or "registration fees" inside "Pay ₹499 registration fees")
            # are dropped cleanly while separate non-overlapping phrases are preserved.
            prioritized = sorted(
                raw_cands,
                key=lambda c: (-(c.end - c.start), -SEVERITY_RANK[c.severity], c.start),
            )
            kept: list[_CandidateEvidence] = []
            seen_keys: set[str] = set()
            for cand in prioritized:
                key = cand.text.lower()
                if key in seen_keys:
                    continue
                overlaps_same_tactic = any(
                    not (cand.end <= s.start or cand.start >= s.end) for s in kept
                )
                if overlaps_same_tactic:
                    continue
                seen_keys.add(key)
                kept.append(cand)

            if not kept:
                continue

            # Order final evidence phrases by position in the original message.
            kept.sort(key=lambda c: (c.start, c.end))
            evidences = [c.text for c in kept]

            template = TACTIC_TEMPLATES[tactic_name]
            rank = tactic_base_rank.get(tactic_name, 1)
            # Escalate one tier when supported by multiple distinct phrases or rules.
            if len(evidences) >= 2 or len(tactic_rule_categories[tactic_name]) >= 2:
                rank = min(3, rank + 1)
            detected_tactics.append(
                DetectedTactic(
                    name=template.name,
                    severity=RANK_TO_SEVERITY[rank],
                    explanation=template.explanation,
                    evidence=evidences[:3],
                )
            )
        detected_tactics.sort(key=lambda t: (-SEVERITY_RANK[t.severity], t.name))

        # Notice ordinary URLs without claiming we visited them.
        has_any_url = bool(URL_GENERAL_PATTERN.search(message))
        has_suspicious_link_rule = any(r.rule_id == "suspicious_link" for r in matched_rules)
        if has_any_url and not has_suspicious_link_rule:
            missing_verification.append(
                "Destination reputation of embedded link(s) — Phase 2 does not visit or fetch URLs."
            )

        # Calculate heuristic risk score (0-100, NOT a calibrated probability).
        matched_ids = {r.rule_id for r in matched_rules}
        base_score = sum(rule.weight for rule in matched_rules)

        combo_notes: list[str] = []
        combo_score = 0
        for required_ids, bonus, description in COMBO_BONUSES:
            if required_ids.issubset(matched_ids):
                combo_score += bonus
                combo_notes.append(description)

        if prompt_injection_detected:
            # Suspicious-intent bump — never lets injected text reduce the score!
            base_score += 12

        risk_score = max(0, min(100, base_score + combo_score))

        # Classify risk level & craft consistent summary / recommended actions.
        insufficient = _has_insufficient_context(message, matched_rules, prompt_injection_detected)
        rule_count = len(matched_rules)

        if insufficient:
            risk_level: RiskLevel = "INCONCLUSIVE"
            confidence: ConfidenceLevel = "LOW"
            if rule_count == 0:
                risk_score = 0
                summary = (
                    "MOCK ANALYSIS: Insufficient context to evaluate this message reliably. "
                    "No known scam indicators were detected. This does not guarantee that the message is safe."
                )
            else:
                # Keep score reflecting the single weak signal without inflating classification.
                risk_score = min(29, risk_score)
                summary = (
                    "MOCK ANALYSIS: Suspicious language was detected, but there is insufficient "
                    "evidence to assess this message reliably. Share the full message context or "
                    "verify directly with the sender."
                )
            missing_verification.append(
                "Full message body, sender identity, and any links or attachments received."
            )
            recommended_actions.append(
                "Do not act on brief or unclear messages alone — verify with the sender through an official channel."
            )
        else:
            risk_level = _classify_score(risk_score)
            if rule_count >= 3 or combo_score >= 15:
                # Mock rule engine intentionally caps confidence at MEDIUM.
                confidence = "MEDIUM"
            else:
                confidence = "LOW"

            if risk_level == "HIGH":
                summary = (
                    f"MOCK ANALYSIS: High Risk — strong scam indicators detected ({rule_count} rule "
                    f"match{'es' if rule_count != 1 else ''}). Do not respond, click links, "
                    "or share sensitive details until independently verified."
                )
            elif risk_level == "MEDIUM":
                summary = (
                    f"MOCK ANALYSIS: Suspicious — several indicators detected ({rule_count} rule "
                    f"match{'es' if rule_count != 1 else ''}). Treat cautiously and verify "
                    "through official channels before acting."
                )
            elif risk_score == 0:
                summary = (
                    "MOCK ANALYSIS: No known scam indicators were detected. "
                    "This does not guarantee that the message is safe."
                )
            else:
                summary = (
                    f"MOCK ANALYSIS: Few Indicators Detected ({rule_count} rule "
                    f"match{'es' if rule_count != 1 else ''}). "
                    "This does not guarantee that the message is safe — verify unexpected requests independently."
                )

        if combo_notes:
            suspicious_indicators.append(
                f"Combined risk pattern: {'; '.join(combo_notes)}"
            )

        if not missing_verification:
            missing_verification.append(
                "Sender authenticity confirmed via an official website, app, or known phone number."
            )

        if not recommended_actions:
            recommended_actions.append(
                "Verify unexpected requests through official channels before clicking links or replying."
            )

        # Include official India cybercrime reporting resources consistently.
        if risk_level in {"HIGH", "MEDIUM"} or any(
            r.category in {"impersonation", "credential_theft", "payment_fraud", "advance_fee", "authority_scam"}
            for r in matched_rules
        ):
            recommended_actions.extend(INDIA_REPORTING_ACTIONS)
        else:
            recommended_actions.append(
                "If anything still feels suspicious, verify independently or report cyber fraud in India at https://cybercrime.gov.in/ or call 1930."
            )

        # Transparent limitations list.
        limitations = [
            "MOCK ANALYSIS ONLY: Generated by deterministic offline keyword/pattern rules, not Gemini AI.",
            "The 0–100 risk score is a heuristic indicator sum (capped per rule), NOT a statistically calibrated probability.",
            "URLs inside the message are never visited, fetched, or checked against live threat intelligence feeds in Phase 2.",
        ]
        if request.language and request.language != "en":
            limitations.append(
                f"Selected language '{request.language}' is noted, but Phase 2 mock rules primarily match English patterns. "
                "Multilingual AI analysis is planned for Phase 7."
            )
        if has_any_url:
            limitations.append(
                "Full URL reputation checks (Safe Browsing, VirusTotal, domain age) are planned for Phase 4."
            )

        return ScanResponse(
            analysis_mode="mock",
            provider=self.name,
            risk_score=risk_score,
            risk_level=risk_level,
            risk_label=RISK_LABELS[risk_level],
            summary=summary,
            detected_tactics=detected_tactics,
            evidence=evidence_items,
            suspicious_indicators=suspicious_indicators,
            missing_verification=missing_verification,
            recommended_actions=recommended_actions,
            confidence=confidence,
            limitations=limitations,
            prompt_injection_detected=prompt_injection_detected,
        )
