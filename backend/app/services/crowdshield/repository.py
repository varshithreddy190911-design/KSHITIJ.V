from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4


class CrowdShieldRepositoryError(Exception):
    """Base error raised by CrowdShield persistence implementations."""


class CrowdShieldNotConfiguredError(CrowdShieldRepositoryError):
    """Raised when CrowdShield backend env vars are missing or disabled."""


class CrowdShieldUnavailableError(CrowdShieldRepositoryError):
    """Raised when Supabase RPCs/tables cannot be reached or time out."""


class CrowdShieldNotFoundError(CrowdShieldRepositoryError):
    """Raised when a referenced cluster does not exist or is not active."""


class CrowdShieldConflictError(CrowdShieldRepositoryError):
    """Raised on unique constraint collision (e.g., HMAC rotation convergence)."""


class CrowdShieldInvalidOperationError(CrowdShieldRepositoryError):
    """Raised for invalid state/parameters rejected by the database RPC."""


@dataclass(frozen=True)
class ClusterRecord:
    """Internal server-side cluster projection (never serialized directly to API responses)."""

    id: UUID
    hmac_key_version: int
    exact_fingerprint: str
    previous_hmac_key_version: int | None
    previous_exact_fingerprint: str | None
    template_signature: str
    token_signature: list[str]
    tactic_signature: list[str]
    scam_category: str
    risk_level: str
    total_reports: int
    distinct_users: int
    first_seen_at: datetime
    last_seen_at: datetime
    status: str = "active"


@dataclass(frozen=True)
class PublicClusterRow:
    """Public-safe cluster summary row (>= min_distinct_users, zero hashes/templates)."""

    id: UUID
    scam_category: str
    risk_level: str
    tactic_signature: list[str]
    total_reports: int
    distinct_users: int
    first_seen_at: datetime
    last_seen_at: datetime


class CrowdShieldRepository(Protocol):
    """Persistence contract backed by Supabase service_role RPCs (or in-memory test fake)."""

    def find_by_exact_fingerprint(
        self,
        *,
        key_version: int,
        exact_fingerprint: str,
        previous_key_version: int | None = None,
        previous_exact_fingerprint: str | None = None,
    ) -> ClusterRecord | None: ...

    def list_active_candidates(self, *, limit: int) -> list[ClusterRecord]: ...

    def record_report(
        self,
        *,
        user_id: UUID,
        hmac_key_version: int,
        exact_fingerprint: str,
        template_signature: str,
        token_signature: list[str],
        tactic_signature: list[str],
        scam_category: str,
        risk_level: str,
        source_type: str,
        consent_granted: bool,
        target_cluster_id: UUID | None,
        match_type: str,
        similarity_score: float | None,
        cooldown_seconds: int,
    ) -> dict[str, Any]: ...

    def rotate_cluster_fingerprint(
        self,
        *,
        cluster_id: UUID,
        new_key_version: int,
        new_exact_fingerprint: str,
    ) -> bool: ...

    def upsert_feedback(
        self,
        *,
        user_id: UUID,
        cluster_id: UUID,
        warning_helpful: bool | None,
        helped_recognize_scam: bool | None,
        avoided_suspicious_action: bool | None,
    ) -> dict[str, Any]: ...

    def delete_user_contributions(self, *, user_id: UUID) -> dict[str, Any]: ...

    def get_impact_stats(
        self,
        *,
        cluster_id: UUID | None,
        min_distinct_users: int,
    ) -> dict[str, Any]: ...

    def get_public_stats(self, *, min_distinct_users: int) -> dict[str, Any]: ...

    def list_public_clusters(
        self,
        *,
        min_distinct_users: int,
        limit: int,
        offset: int,
    ) -> list[PublicClusterRow]: ...


def _compute_impact_block(yes_count: int, no_count: int) -> dict[str, Any]:
    answered = yes_count + no_count
    if answered < 2:
        return {
            "yes_count": None,
            "no_count": None,
            "answered_count": None,
            "percentage": None,
            "suppressed": True,
        }
    return {
        "yes_count": yes_count,
        "no_count": no_count,
        "answered_count": answered,
        "percentage": round((yes_count / answered) * 100, 1),
        "suppressed": False,
    }


@dataclass
class _MemReport:
    cluster_id: UUID
    user_id: UUID
    match_type: str
    similarity_score: float | None
    source_type: str
    created_at: datetime


@dataclass
class _MemFeedback:
    cluster_id: UUID
    user_id: UUID
    warning_helpful: bool | None
    helped_recognize_scam: bool | None
    avoided_suspicious_action: bool | None
    updated_at: datetime


@dataclass
class InMemoryCrowdShieldRepository:
    """
    Deterministic in-memory fake mirroring ALL Stage 1 SQL RPC invariants:
    - unique (hmac_key_version, exact_fingerprint)
    - distinct_users computed from remaining report rows
    - repeat-report cooldown throttling
    - hard >= 2 distinct-user floor on public stats/lists/impact
    - independent < 2 answered-response suppression on each feedback metric
    - empty cluster pruning & feedback cascade on delete
    - 23505 collision error on key-rotation convergence (never overwrites!)
    """

    clusters: dict[UUID, ClusterRecord] = field(default_factory=dict)
    reports: list[_MemReport] = field(default_factory=list)
    feedback: dict[tuple[UUID, UUID], _MemFeedback] = field(default_factory=dict)

    def _recompute_cluster(self, cluster_id: UUID) -> None:
        cluster = self.clusters.get(cluster_id)
        if not cluster:
            return
        rows = [r for r in self.reports if r.cluster_id == cluster_id]
        if not rows:
            del self.clusters[cluster_id]
            self.feedback = {
                k: v for k, v in self.feedback.items() if k[0] != cluster_id
            }
            return
        distinct = len({r.user_id for r in rows})
        first = min(r.created_at for r in rows)
        last = max(r.created_at for r in rows)
        self.clusters[cluster_id] = ClusterRecord(
            id=cluster.id,
            hmac_key_version=cluster.hmac_key_version,
            exact_fingerprint=cluster.exact_fingerprint,
            previous_hmac_key_version=cluster.previous_hmac_key_version,
            previous_exact_fingerprint=cluster.previous_exact_fingerprint,
            template_signature=cluster.template_signature,
            token_signature=cluster.token_signature,
            tactic_signature=cluster.tactic_signature,
            scam_category=cluster.scam_category,
            risk_level=cluster.risk_level,
            total_reports=len(rows),
            distinct_users=distinct,
            first_seen_at=first,
            last_seen_at=last,
            status=cluster.status,
        )

    def find_by_exact_fingerprint(
        self,
        *,
        key_version: int,
        exact_fingerprint: str,
        previous_key_version: int | None = None,
        previous_exact_fingerprint: str | None = None,
    ) -> ClusterRecord | None:
        for cluster in self.clusters.values():
            if cluster.status != "active":
                continue
            if (
                cluster.hmac_key_version == key_version
                and cluster.exact_fingerprint == exact_fingerprint
            ):
                return cluster
            if (
                cluster.previous_hmac_key_version == key_version
                and cluster.previous_exact_fingerprint == exact_fingerprint
            ):
                return cluster
        if previous_key_version is not None and previous_exact_fingerprint is not None:
            for cluster in self.clusters.values():
                if cluster.status != "active":
                    continue
                if (
                    cluster.hmac_key_version == previous_key_version
                    and cluster.exact_fingerprint == previous_exact_fingerprint
                ):
                    return cluster
                if (
                    cluster.previous_hmac_key_version == previous_key_version
                    and cluster.previous_exact_fingerprint == previous_exact_fingerprint
                ):
                    return cluster
        return None

    def list_active_candidates(self, *, limit: int) -> list[ClusterRecord]:
        active = [c for c in self.clusters.values() if c.status == "active"]
        active.sort(key=lambda c: c.last_seen_at, reverse=True)
        return active[:limit]

    def record_report(
        self,
        *,
        user_id: UUID,
        hmac_key_version: int,
        exact_fingerprint: str,
        template_signature: str,
        token_signature: list[str],
        tactic_signature: list[str],
        scam_category: str,
        risk_level: str,
        source_type: str,
        consent_granted: bool,
        target_cluster_id: UUID | None,
        match_type: str,
        similarity_score: float | None,
        cooldown_seconds: int,
    ) -> dict[str, Any]:
        if consent_granted is not True:
            raise CrowdShieldInvalidOperationError("Explicit community consent is required.")
        if match_type not in ("new", "exact", "similar"):
            raise CrowdShieldInvalidOperationError("Invalid match_type.")
        if cooldown_seconds < 0:
            raise CrowdShieldInvalidOperationError("Cooldown must be non-negative.")
        if target_cluster_id is not None and match_type == "new":
            raise CrowdShieldInvalidOperationError("match_type cannot be 'new' with target_cluster_id.")

        now = datetime.now(timezone.utc)
        if target_cluster_id is not None:
            cluster = self.clusters.get(target_cluster_id)
            if cluster is None:
                raise CrowdShieldNotFoundError("Target CrowdShield cluster not found.")
            if cluster.status != "active":
                raise CrowdShieldInvalidOperationError(
                    f"Target CrowdShield cluster is {cluster.status} and cannot accept reports."
                )
            effective_match = match_type
        else:
            existing = next(
                (
                    c
                    for c in self.clusters.values()
                    if c.hmac_key_version == hmac_key_version
                    and c.exact_fingerprint == exact_fingerprint
                ),
                None,
            )
            if existing is None:
                cid = uuid4()
                cluster = ClusterRecord(
                    id=cid,
                    hmac_key_version=hmac_key_version,
                    exact_fingerprint=exact_fingerprint,
                    previous_hmac_key_version=None,
                    previous_exact_fingerprint=None,
                    template_signature=template_signature,
                    token_signature=list(token_signature),
                    tactic_signature=list(tactic_signature),
                    scam_category=scam_category,
                    risk_level=risk_level,
                    total_reports=0,
                    distinct_users=0,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                self.clusters[cid] = cluster
                effective_match = "new"
            else:
                if existing.status != "active":
                    raise CrowdShieldInvalidOperationError(
                        f"Matched CrowdShield cluster is {existing.status} and cannot accept reports."
                    )
                cluster = existing
                effective_match = "exact"

        prior = [r for r in self.reports if r.cluster_id == cluster.id and r.user_id == user_id]
        is_new_distinct = len(prior) == 0
        recent = False
        if not is_new_distinct and cooldown_seconds > 0:
            cutoff = now - timedelta(seconds=cooldown_seconds)
            recent = any(r.created_at > cutoff for r in prior)

        recorded = False
        if is_new_distinct or not recent:
            self.reports.append(
                _MemReport(
                    cluster_id=cluster.id,
                    user_id=user_id,
                    match_type=effective_match,
                    similarity_score=similarity_score,
                    source_type=source_type,
                    created_at=now,
                )
            )
            recorded = True
            self._recompute_cluster(cluster.id)

        updated = self.clusters[cluster.id]
        return {
            "cluster_id": str(updated.id),
            "match_type": effective_match,
            "report_recorded": recorded,
            "is_new_distinct_user": is_new_distinct,
            "scam_category": updated.scam_category,
            "risk_level": updated.risk_level,
            "tactic_signature": list(updated.tactic_signature),
            "total_reports": updated.total_reports,
            "distinct_users": updated.distinct_users,
            "first_seen_at": updated.first_seen_at.isoformat(),
            "last_seen_at": updated.last_seen_at.isoformat(),
        }

    def rotate_cluster_fingerprint(
        self,
        *,
        cluster_id: UUID,
        new_key_version: int,
        new_exact_fingerprint: str,
    ) -> bool:
        cluster = self.clusters.get(cluster_id)
        if cluster is None:
            return False
        if new_key_version < cluster.hmac_key_version:
            raise CrowdShieldInvalidOperationError("HMAC key-version downgrade is not allowed.")
        if (
            cluster.hmac_key_version == new_key_version
            and cluster.exact_fingerprint == new_exact_fingerprint
        ):
            return True
        collision = any(
            c.id != cluster_id
            and c.hmac_key_version == new_key_version
            and c.exact_fingerprint == new_exact_fingerprint
            for c in self.clusters.values()
        )
        if collision:
            raise CrowdShieldConflictError(
                "Target HMAC fingerprint already belongs to another cluster."
            )
        self.clusters[cluster_id] = ClusterRecord(
            id=cluster.id,
            hmac_key_version=new_key_version,
            exact_fingerprint=new_exact_fingerprint,
            previous_hmac_key_version=cluster.hmac_key_version,
            previous_exact_fingerprint=cluster.exact_fingerprint,
            template_signature=cluster.template_signature,
            token_signature=cluster.token_signature,
            tactic_signature=cluster.tactic_signature,
            scam_category=cluster.scam_category,
            risk_level=cluster.risk_level,
            total_reports=cluster.total_reports,
            distinct_users=cluster.distinct_users,
            first_seen_at=cluster.first_seen_at,
            last_seen_at=cluster.last_seen_at,
            status=cluster.status,
        )
        return True

    def upsert_feedback(
        self,
        *,
        user_id: UUID,
        cluster_id: UUID,
        warning_helpful: bool | None,
        helped_recognize_scam: bool | None,
        avoided_suspicious_action: bool | None,
    ) -> dict[str, Any]:
        if (
            warning_helpful is None
            and helped_recognize_scam is None
            and avoided_suspicious_action is None
        ):
            raise CrowdShieldInvalidOperationError("At least one feedback response is required.")
        cluster = self.clusters.get(cluster_id)
        if cluster is None or cluster.status != "active":
            raise CrowdShieldNotFoundError("Target CrowdShield cluster not found or not active.")

        now = datetime.now(timezone.utc)
        existing = self.feedback.get((cluster_id, user_id))
        if existing is None:
            row = _MemFeedback(
                cluster_id=cluster_id,
                user_id=user_id,
                warning_helpful=warning_helpful,
                helped_recognize_scam=helped_recognize_scam,
                avoided_suspicious_action=avoided_suspicious_action,
                updated_at=now,
            )
        else:
            row = _MemFeedback(
                cluster_id=cluster_id,
                user_id=user_id,
                warning_helpful=(
                    warning_helpful if warning_helpful is not None else existing.warning_helpful
                ),
                helped_recognize_scam=(
                    helped_recognize_scam
                    if helped_recognize_scam is not None
                    else existing.helped_recognize_scam
                ),
                avoided_suspicious_action=(
                    avoided_suspicious_action
                    if avoided_suspicious_action is not None
                    else existing.avoided_suspicious_action
                ),
                updated_at=now,
            )
        self.feedback[(cluster_id, user_id)] = row
        return {
            "cluster_id": str(cluster_id),
            "warning_helpful": row.warning_helpful,
            "helped_recognize_scam": row.helped_recognize_scam,
            "avoided_suspicious_action": row.avoided_suspicious_action,
            "updated_at": row.updated_at.isoformat(),
        }

    def delete_user_contributions(self, *, user_id: UUID) -> dict[str, Any]:
        affected = {r.cluster_id for r in self.reports if r.user_id == user_id}
        fb_before = len(self.feedback)
        self.feedback = {k: v for k, v in self.feedback.items() if k[1] != user_id}
        fb_deleted = fb_before - len(self.feedback)

        r_before = len(self.reports)
        self.reports = [r for r in self.reports if r.user_id != user_id]
        r_deleted = r_before - len(self.reports)

        removed = 0
        for cid in affected:
            self._recompute_cluster(cid)
            if cid not in self.clusters:
                removed += 1

        return {
            "reports_deleted": r_deleted,
            "feedback_deleted": fb_deleted,
            "clusters_affected": len(affected),
            "clusters_removed": removed,
        }

    def get_impact_stats(
        self,
        *,
        cluster_id: UUID | None,
        min_distinct_users: int,
    ) -> dict[str, Any]:
        min_users = max(min_distinct_users, 2)
        allowed_clusters = {
            c.id
            for c in self.clusters.values()
            if c.status == "active"
            and c.distinct_users >= min_users
            and (cluster_id is None or c.id == cluster_id)
        }
        rows = [v for v in self.feedback.values() if v.cluster_id in allowed_clusters]
        return {
            "warning_helpful": _compute_impact_block(
                sum(1 for r in rows if r.warning_helpful is True),
                sum(1 for r in rows if r.warning_helpful is False),
            ),
            "helped_recognize_scam": _compute_impact_block(
                sum(1 for r in rows if r.helped_recognize_scam is True),
                sum(1 for r in rows if r.helped_recognize_scam is False),
            ),
            "avoided_suspicious_action": _compute_impact_block(
                sum(1 for r in rows if r.avoided_suspicious_action is True),
                sum(1 for r in rows if r.avoided_suspicious_action is False),
            ),
        }

    def get_public_stats(self, *, min_distinct_users: int) -> dict[str, Any]:
        min_users = max(min_distinct_users, 2)
        pub = [
            c
            for c in self.clusters.values()
            if c.status == "active" and c.distinct_users >= min_users
        ]
        pub_ids = {c.id for c in pub}
        distinct_contributors = len({r.user_id for r in self.reports if r.cluster_id in pub_ids})

        cat_map: dict[str, tuple[int, int]] = {}
        tactic_map: dict[str, int] = {}
        for c in pub:
            pc, rc = cat_map.get(c.scam_category, (0, 0))
            cat_map[c.scam_category] = (pc + 1, rc + c.total_reports)
            for t in c.tactic_signature:
                tactic_map[t] = tactic_map.get(t, 0) + 1

        top_categories = [
            {"category": cat, "pattern_count": pc, "report_count": rc}
            for cat, (pc, rc) in sorted(cat_map.items(), key=lambda item: (-item[1][1], item[0]))[:10]
        ]
        top_tactics = [
            {"tactic": t, "pattern_count": cnt}
            for t, cnt in sorted(tactic_map.items(), key=lambda item: (-item[1], item[0]))[:10]
        ]
        return {
            "min_distinct_users_threshold": min_users,
            "active_patterns": len(pub),
            "total_reports": sum(c.total_reports for c in pub),
            "distinct_contributors": distinct_contributors,
            "top_categories": top_categories,
            "top_tactics": top_tactics,
            "impact": self.get_impact_stats(cluster_id=None, min_distinct_users=min_users),
        }

    def list_public_clusters(
        self,
        *,
        min_distinct_users: int,
        limit: int,
        offset: int,
    ) -> list[PublicClusterRow]:
        min_users = max(min_distinct_users, 2)
        pub = [
            c
            for c in self.clusters.values()
            if c.status == "active" and c.distinct_users >= min_users
        ]
        pub.sort(key=lambda c: c.last_seen_at, reverse=True)
        return [
            PublicClusterRow(
                id=c.id,
                scam_category=c.scam_category,
                risk_level=c.risk_level,
                tactic_signature=list(c.tactic_signature),
                total_reports=c.total_reports,
                distinct_users=c.distinct_users,
                first_seen_at=c.first_seen_at,
                last_seen_at=c.last_seen_at,
            )
            for c in pub[offset : offset + limit]
        ]
