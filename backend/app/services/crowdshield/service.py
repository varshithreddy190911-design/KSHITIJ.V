import logging
from datetime import datetime
from typing import Literal
from uuid import UUID

from app.core.config import Settings
from app.schemas.crowdshield import (
    ALLOWED_SCAM_CATEGORIES,
    CrowdShieldClusterListResponse,
    CrowdShieldClusterSummary,
    CrowdShieldContributionResult,
    CrowdShieldDeleteContributionsResponse,
    CrowdShieldFeedbackResponse,
    CrowdShieldImpactStats,
    CrowdShieldScanMatch,
    CrowdShieldStatsResponse,
)
from app.schemas.scan import ScanResponse
from app.services.crowdshield.fingerprint import (
    canonicalize_exact_text,
    compute_exact_fingerprint,
)
from app.services.crowdshield.repository import (
    ClusterRecord,
    CrowdShieldConflictError,
    CrowdShieldNotConfiguredError,
    CrowdShieldRepository,
    CrowdShieldRepositoryError,
)
from app.services.crowdshield.similarity import (
    PreparedCrowdShieldPayload,
    build_opaque_payload,
    score_similarity,
)

logger = logging.getLogger("phishguard.crowdshield")

# Priority order when choosing one canonical scam_category from matched evidence categories.
_CATEGORY_PRIORITY: dict[str, int] = {
    "credential_theft": 100,
    "authority_scam": 95,
    "advance_fee": 90,
    "job_scam": 85,
    "malware_install": 82,
    "payment_fraud": 80,
    "impersonation": 75,
    "reward_lure": 70,
    "threat": 65,
    "malicious_link": 60,
    "secrecy": 55,
    "emotional_manipulation": 50,
    "social_engineering": 45,
    "urgency": 40,
    "scarcity": 35,
    "social_proof": 30,
    "bank_kyc": 75,
    "general": 0,
}


def derive_scam_category(analysis: ScanResponse) -> str:
    """Deterministically derive a DB-allowed scam_category from fresh server-side analysis."""
    best = "general"
    best_rank = -1
    for item in analysis.evidence:
        cat = item.category
        if cat in ALLOWED_SCAM_CATEGORIES:
            rank = _CATEGORY_PRIORITY.get(cat, 10)
            if rank > best_rank:
                best = cat
                best_rank = rank
    return best


class CrowdShieldService:
    """
    Coordinates privacy-preserving exact/similar matching, consented contributions,
    feedback deduplication, rotation collision safety, and k-anonymous public stats.
    """

    def __init__(self, settings: Settings, repository: CrowdShieldRepository) -> None:
        self._settings = settings
        self._repo = repository

    @property
    def is_ready(self) -> bool:
        return self._settings.is_crowdshield_ready

    def _require_ready(self) -> tuple[str, int]:
        if not self._settings.is_crowdshield_ready:
            raise CrowdShieldNotConfiguredError(
                "CrowdShield is disabled or not configured on this server."
            )
        return (
            (self._settings.crowdshield_hmac_secret or "").strip(),
            self._settings.crowdshield_hmac_key_version,
        )

    def _prepare_payload(self, message: str, analysis: ScanResponse) -> PreparedCrowdShieldPayload:
        secret, key_version = self._require_ready()
        tactics = [t.name for t in analysis.detected_tactics]
        return build_opaque_payload(
            message,
            tactic_names=tactics,
            risk_level=analysis.risk_level,
            secret=secret,
            key_version=key_version,
        )

    def _previous_exact_pair(self, message: str) -> tuple[int | None, str | None]:
        if not self._settings.has_previous_hmac_config:
            return None, None
        canonical = canonicalize_exact_text(message)
        prev_secret = (self._settings.crowdshield_previous_hmac_secret or "").strip()
        prev_ver = self._settings.crowdshield_previous_hmac_key_version
        assert prev_ver is not None
        prev_fp = compute_exact_fingerprint(canonical, secret=prev_secret, key_version=prev_ver)
        return prev_ver, prev_fp

    def _find_best_match(
        self,
        *,
        message: str,
        payload: PreparedCrowdShieldPayload,
    ) -> tuple[Literal["exact", "similar"] | None, ClusterRecord | None, float | None]:
        prev_ver, prev_fp = self._previous_exact_pair(message)
        exact_cluster = self._repo.find_by_exact_fingerprint(
            key_version=payload.hmac_key_version,
            exact_fingerprint=payload.exact_fingerprint,
            previous_key_version=prev_ver,
            previous_exact_fingerprint=prev_fp,
        )
        if exact_cluster is not None:
            return "exact", exact_cluster, 1.0

        if not payload.similarity_eligible:
            return None, None, None

        candidates = self._repo.list_active_candidates(
            limit=self._settings.crowdshield_max_candidate_clusters
        )
        best_cluster: ClusterRecord | None = None
        best_score = 0.0
        for candidate in candidates:
            if candidate.hmac_key_version != payload.hmac_key_version:
                # Only compare opaque feature hashes derived under the same key version.
                continue
            scored = score_similarity(
                payload,
                candidate_template_signature=candidate.template_signature,
                candidate_feature_hashes=candidate.token_signature,
                candidate_tactics=candidate.tactic_signature,
                threshold=self._settings.crowdshield_similarity_threshold,
            )
            if scored.matched and scored.composite_score > best_score:
                best_cluster = candidate
                best_score = scored.composite_score

        if best_cluster is not None:
            return "similar", best_cluster, round(best_score, 3)
        return None, None, None

    def match_read_only(
        self,
        *,
        message: str,
        analysis: ScanResponse,
        fail_open: bool = False,
    ) -> CrowdShieldScanMatch:
        """
        Read-only exact & similar match check.

        - NEVER stores or contributes the submitted message.
        - Hides single-user clusters (< min_public_distinct_users) as `no_match`
          to prevent membership-inference probing.
        - When `fail_open=True` (used by normal /scan and /screenshot-scan), returns
          `status="unavailable"` instead of breaking scanning if CrowdShield is down.
        """
        if not self.is_ready:
            return CrowdShieldScanMatch(
                status="unavailable",
                note="CrowdShield community matching is currently disabled or not configured.",
            )

        try:
            payload = self._prepare_payload(message, analysis)
            match_type, cluster, sim_score = self._find_best_match(
                message=message,
                payload=payload,
            )
            min_users = max(self._settings.crowdshield_min_public_distinct_users, 2)
            if cluster is None or cluster.distinct_users < min_users or match_type is None:
                return CrowdShieldScanMatch(
                    status="no_match",
                    note="No previously corroborated community pattern matched this message.",
                )

            impact_raw = self._repo.get_impact_stats(
                cluster_id=cluster.id,
                min_distinct_users=min_users,
            )
            return CrowdShieldScanMatch(
                status="matched",
                match_type=match_type,
                similarity_score=sim_score,
                cluster_id=cluster.id,
                scam_category=cluster.scam_category,
                risk_level=cluster.risk_level,  # type: ignore[arg-type]
                tactic_names=list(cluster.tactic_signature),
                total_reports=cluster.total_reports,
                distinct_users=cluster.distinct_users,
                first_seen_at=cluster.first_seen_at,
                last_seen_at=cluster.last_seen_at,
                impact=CrowdShieldImpactStats.model_validate(impact_raw),
                note=(
                    "Exact match with a community-reported scam pattern."
                    if match_type == "exact"
                    else f"Similar to a community-reported scam pattern ({round((sim_score or 0) * 100)}% similarity)."
                ),
            )
        except CrowdShieldRepositoryError as exc:
            if not fail_open:
                raise
            logger.warning("CrowdShield read-only lookup unavailable: %s", type(exc).__name__)
            return CrowdShieldScanMatch(
                status="unavailable",
                note="CrowdShield community matching is temporarily unavailable.",
            )

    def contribute(
        self,
        *,
        user_id: UUID,
        message: str,
        analysis: ScanResponse,
        source_type: Literal["text_scan", "screenshot_ocr"],
        community_consent: bool,
    ) -> CrowdShieldContributionResult:
        """
        Record an explicitly consented, opaque anonymized pattern using fresh server-side analysis.
        """
        if community_consent is not True:
            raise ValueError("Explicit community contribution consent is required.")

        payload = self._prepare_payload(message, analysis)
        match_type, cluster, sim_score = self._find_best_match(
            message=message,
            payload=payload,
        )
        scam_category = derive_scam_category(analysis)
        rpc_res = self._repo.record_report(
            user_id=user_id,
            hmac_key_version=payload.hmac_key_version,
            exact_fingerprint=payload.exact_fingerprint,
            template_signature=payload.template_signature,
            token_signature=list(payload.feature_hashes),
            tactic_signature=list(payload.tactic_signature),
            scam_category=scam_category,
            risk_level=analysis.risk_level,
            source_type=source_type,
            consent_granted=True,
            target_cluster_id=cluster.id if cluster is not None else None,
            match_type=match_type if match_type is not None else "new",
            similarity_score=sim_score,
            cooldown_seconds=self._settings.crowdshield_report_cooldown_seconds,
        )

        min_users = max(self._settings.crowdshield_min_public_distinct_users, 2)
        distinct_users = int(rpc_res["distinct_users"])
        visible = distinct_users >= min_users
        note = (
            "Your anonymized report was recorded and meets the public visibility threshold."
            if visible
            else (
                "Your anonymized report was recorded privately. It will appear publicly only "
                f"after at least {min_users} distinct users report this pattern."
            )
        )
        if not rpc_res["report_recorded"]:
            note = (
                "You recently reported this pattern — repeat cooldown prevented duplicate count "
                "inflation. " + note
            )

        logger.info(
            "CrowdShield contribution processed match=%s source=%s recorded=%s new_distinct=%s",
            rpc_res["match_type"],
            source_type,
            rpc_res["report_recorded"],
            rpc_res["is_new_distinct_user"],
        )
        return CrowdShieldContributionResult(
            cluster_id=UUID(str(rpc_res["cluster_id"])),
            match_type=rpc_res["match_type"],
            report_recorded=bool(rpc_res["report_recorded"]),
            is_new_distinct_user=bool(rpc_res["is_new_distinct_user"]),
            source_type=source_type,
            scam_category=str(rpc_res["scam_category"]),
            risk_level=rpc_res["risk_level"],
            tactic_names=list(rpc_res.get("tactic_signature") or []),
            total_reports=int(rpc_res["total_reports"]),
            distinct_users=distinct_users,
            first_seen_at=datetime.fromisoformat(str(rpc_res["first_seen_at"]).replace("Z", "+00:00")),
            last_seen_at=datetime.fromisoformat(str(rpc_res["last_seen_at"]).replace("Z", "+00:00")),
            visible_publicly=visible,
            note=note,
        )

    def safe_rotate_cluster_key(
        self,
        *,
        cluster_id: UUID,
        new_key_version: int,
        new_exact_fingerprint: str,
    ) -> Literal["rotated", "not_found", "collision"]:
        """
        Rotate a cluster's HMAC digest safely — NEVER overwrites another cluster on 23505 collision.
        """
        self._require_ready()
        try:
            updated = self._repo.rotate_cluster_fingerprint(
                cluster_id=cluster_id,
                new_key_version=new_key_version,
                new_exact_fingerprint=new_exact_fingerprint,
            )
            return "rotated" if updated else "not_found"
        except CrowdShieldConflictError:
            logger.warning(
                "CrowdShield HMAC rotation collision skipped cluster=%s new_version=%d",
                str(cluster_id)[:8],
                new_key_version,
            )
            return "collision"

    def submit_feedback(
        self,
        *,
        user_id: UUID,
        cluster_id: UUID,
        warning_helpful: bool | None,
        helped_recognize_scam: bool | None,
        avoided_suspicious_action: bool | None,
    ) -> CrowdShieldFeedbackResponse:
        self._require_ready()
        res = self._repo.upsert_feedback(
            user_id=user_id,
            cluster_id=cluster_id,
            warning_helpful=warning_helpful,
            helped_recognize_scam=helped_recognize_scam,
            avoided_suspicious_action=avoided_suspicious_action,
        )
        return CrowdShieldFeedbackResponse(
            cluster_id=UUID(str(res["cluster_id"])),
            warning_helpful=res.get("warning_helpful"),
            helped_recognize_scam=res.get("helped_recognize_scam"),
            avoided_suspicious_action=res.get("avoided_suspicious_action"),
            updated_at=datetime.fromisoformat(str(res["updated_at"]).replace("Z", "+00:00")),
        )

    def delete_my_contributions(self, *, user_id: UUID) -> CrowdShieldDeleteContributionsResponse:
        self._require_ready()
        res = self._repo.delete_user_contributions(user_id=user_id)
        return CrowdShieldDeleteContributionsResponse.model_validate(res)

    def get_public_stats(self) -> CrowdShieldStatsResponse:
        self._require_ready()
        min_users = max(self._settings.crowdshield_min_public_distinct_users, 2)
        res = self._repo.get_public_stats(min_distinct_users=min_users)
        return CrowdShieldStatsResponse.model_validate(res)

    def list_public_clusters(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> CrowdShieldClusterListResponse:
        self._require_ready()
        min_users = max(self._settings.crowdshield_min_public_distinct_users, 2)
        bounded_limit = max(1, min(limit, 50))
        bounded_offset = max(0, offset)
        rows = self._repo.list_public_clusters(
            min_distinct_users=min_users,
            limit=bounded_limit,
            offset=bounded_offset,
        )
        items: list[CrowdShieldClusterSummary] = []
        for row in rows:
            impact_raw = self._repo.get_impact_stats(
                cluster_id=row.id,
                min_distinct_users=min_users,
            )
            items.append(
                CrowdShieldClusterSummary(
                    cluster_id=row.id,
                    scam_category=row.scam_category,
                    risk_level=row.risk_level,  # type: ignore[arg-type]
                    tactic_names=row.tactic_signature,
                    total_reports=row.total_reports,
                    distinct_users=row.distinct_users,
                    first_seen_at=row.first_seen_at,
                    last_seen_at=row.last_seen_at,
                    impact=CrowdShieldImpactStats.model_validate(impact_raw),
                )
            )
        return CrowdShieldClusterListResponse(
            min_distinct_users_threshold=min_users,
            limit=bounded_limit,
            offset=bounded_offset,
            items=items,
        )
