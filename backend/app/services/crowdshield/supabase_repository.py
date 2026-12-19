import logging
from datetime import datetime
from typing import Any
from uuid import UUID

import httpx

from app.core.config import Settings
from app.services.crowdshield.repository import (
    ClusterRecord,
    CrowdShieldConflictError,
    CrowdShieldInvalidOperationError,
    CrowdShieldNotConfiguredError,
    CrowdShieldNotFoundError,
    CrowdShieldUnavailableError,
    PublicClusterRow,
)

logger = logging.getLogger("phishguard.crowdshield.db")

_INTERNAL_CLUSTER_SELECT = (
    "id,hmac_key_version,exact_fingerprint,previous_hmac_key_version,"
    "previous_exact_fingerprint,template_signature,token_signature,"
    "tactic_signature,scam_category,risk_level,total_reports,"
    "distinct_users,first_seen_at,last_seen_at,status"
)
_PUBLIC_CLUSTER_SELECT = (
    "id,scam_category,risk_level,tactic_signature,"
    "total_reports,distinct_users,first_seen_at,last_seen_at"
)


def _parse_dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _to_cluster_record(row: dict[str, Any]) -> ClusterRecord:
    return ClusterRecord(
        id=UUID(str(row["id"])),
        hmac_key_version=int(row["hmac_key_version"]),
        exact_fingerprint=str(row["exact_fingerprint"]),
        previous_hmac_key_version=(
            int(row["previous_hmac_key_version"])
            if row.get("previous_hmac_key_version") is not None
            else None
        ),
        previous_exact_fingerprint=(
            str(row["previous_exact_fingerprint"])
            if row.get("previous_exact_fingerprint") is not None
            else None
        ),
        template_signature=str(row["template_signature"]),
        token_signature=list(row.get("token_signature") or []),
        tactic_signature=list(row.get("tactic_signature") or []),
        scam_category=str(row["scam_category"]),
        risk_level=str(row["risk_level"]),
        total_reports=int(row["total_reports"]),
        distinct_users=int(row["distinct_users"]),
        first_seen_at=_parse_dt(str(row["first_seen_at"])),
        last_seen_at=_parse_dt(str(row["last_seen_at"])),
        status=str(row.get("status", "active")),
    )


class SupabaseCrowdShieldRepository:
    """
    Backend-only Supabase PostgREST client using SUPABASE_SERVICE_ROLE_KEY.

    Security guarantees:
    - Never instantiated or exposed in frontend code.
    - Disables HTTP redirects and enforces strict request timeouts.
    - Maps PostgreSQL SQLSTATE errors safely without leaking raw bodies or secrets.
    - Never logs service_role keys, bearer tokens, fingerprints, or message content.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _base_url(self) -> str:
        if not self._settings.is_crowdshield_ready:
            raise CrowdShieldNotConfiguredError(
                "CrowdShield backend is not configured on this server."
            )
        return (self._settings.supabase_url or "").strip().rstrip("/")

    def _headers(self) -> dict[str, str]:
        service_key = (self._settings.supabase_service_role_key or "").strip()
        return {
            "apikey": service_key,
            "Authorization": f"Bearer {service_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _raise_for_postgrest_error(self, resp: httpx.Response) -> None:
        code = ""
        try:
            err = resp.json()
            code = str(err.get("code", ""))
        except ValueError:
            pass

        if code == "23505" or resp.status_code == 409:
            raise CrowdShieldConflictError("Unique constraint conflict in CrowdShield store.")
        if code == "P0002":
            raise CrowdShieldNotFoundError("Target CrowdShield cluster not found or not active.")
        if code in ("22023", "55000", "23514"):
            raise CrowdShieldInvalidOperationError(
                "CrowdShield operation rejected by database policy."
            )
        logger.warning("CrowdShield Supabase request failed status=%d code=%s", resp.status_code, code)
        raise CrowdShieldUnavailableError("CrowdShield database service is temporarily unavailable.")

    def _rpc(self, fn_name: str, payload: dict[str, Any]) -> Any:
        url = f"{self._base_url()}/rest/v1/rpc/{fn_name}"
        try:
            with httpx.Client(
                timeout=self._settings.crowdshield_timeout_seconds,
                follow_redirects=False,
            ) as client:
                resp = client.post(url, headers=self._headers(), json=payload)
        except httpx.TimeoutException as exc:
            logger.warning("CrowdShield RPC %s timed out.", fn_name)
            raise CrowdShieldUnavailableError("CrowdShield database request timed out.") from exc
        except httpx.RequestError as exc:
            logger.warning("CrowdShield RPC %s network error: %s", fn_name, type(exc).__name__)
            raise CrowdShieldUnavailableError("Could not reach CrowdShield database.") from exc

        if resp.status_code >= 400:
            self._raise_for_postgrest_error(resp)
        return resp.json()

    def _get(self, table: str, params: dict[str, str]) -> list[dict[str, Any]]:
        url = f"{self._base_url()}/rest/v1/{table}"
        try:
            with httpx.Client(
                timeout=self._settings.crowdshield_timeout_seconds,
                follow_redirects=False,
            ) as client:
                resp = client.get(url, headers=self._headers(), params=params)
        except httpx.TimeoutException as exc:
            logger.warning("CrowdShield query on %s timed out.", table)
            raise CrowdShieldUnavailableError("CrowdShield database request timed out.") from exc
        except httpx.RequestError as exc:
            logger.warning("CrowdShield query on %s network error: %s", table, type(exc).__name__)
            raise CrowdShieldUnavailableError("Could not reach CrowdShield database.") from exc

        if resp.status_code >= 400:
            self._raise_for_postgrest_error(resp)
        data = resp.json()
        return data if isinstance(data, list) else []

    def _lookup_fp_pair(
        self,
        *,
        key_version: int,
        exact_fingerprint: str,
    ) -> ClusterRecord | None:
        rows = self._get(
            "crowdshield_clusters",
            {
                "select": _INTERNAL_CLUSTER_SELECT,
                "status": "eq.active",
                "hmac_key_version": f"eq.{key_version}",
                "exact_fingerprint": f"eq.{exact_fingerprint}",
                "limit": "1",
            },
        )
        if rows:
            return _to_cluster_record(rows[0])

        prev_rows = self._get(
            "crowdshield_clusters",
            {
                "select": _INTERNAL_CLUSTER_SELECT,
                "status": "eq.active",
                "previous_hmac_key_version": f"eq.{key_version}",
                "previous_exact_fingerprint": f"eq.{exact_fingerprint}",
                "limit": "1",
            },
        )
        if prev_rows:
            return _to_cluster_record(prev_rows[0])
        return None

    def find_by_exact_fingerprint(
        self,
        *,
        key_version: int,
        exact_fingerprint: str,
        previous_key_version: int | None = None,
        previous_exact_fingerprint: str | None = None,
    ) -> ClusterRecord | None:
        hit = self._lookup_fp_pair(
            key_version=key_version,
            exact_fingerprint=exact_fingerprint,
        )
        if hit is not None:
            return hit
        if previous_key_version is not None and previous_exact_fingerprint is not None:
            return self._lookup_fp_pair(
                key_version=previous_key_version,
                exact_fingerprint=previous_exact_fingerprint,
            )
        return None

    def list_active_candidates(self, *, limit: int) -> list[ClusterRecord]:
        rows = self._get(
            "crowdshield_clusters",
            {
                "select": _INTERNAL_CLUSTER_SELECT,
                "status": "eq.active",
                "order": "last_seen_at.desc",
                "limit": str(max(1, limit)),
            },
        )
        return [_to_cluster_record(r) for r in rows]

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
        return self._rpc(
            "record_crowdshield_report",
            {
                "p_user_id": str(user_id),
                "p_hmac_key_version": hmac_key_version,
                "p_exact_fingerprint": exact_fingerprint,
                "p_template_signature": template_signature,
                "p_token_signature": token_signature,
                "p_tactic_signature": tactic_signature,
                "p_scam_category": scam_category,
                "p_risk_level": risk_level,
                "p_source_type": source_type,
                "p_consent_granted": consent_granted,
                "p_target_cluster_id": str(target_cluster_id) if target_cluster_id else None,
                "p_match_type": match_type,
                "p_similarity_score": round(similarity_score, 3) if similarity_score is not None else None,
                "p_cooldown_seconds": cooldown_seconds,
            },
        )

    def rotate_cluster_fingerprint(
        self,
        *,
        cluster_id: UUID,
        new_key_version: int,
        new_exact_fingerprint: str,
    ) -> bool:
        result = self._rpc(
            "rotate_crowdshield_cluster_fingerprint",
            {
                "p_cluster_id": str(cluster_id),
                "p_new_key_version": new_key_version,
                "p_new_exact_fingerprint": new_exact_fingerprint,
            },
        )
        return bool(result)

    def upsert_feedback(
        self,
        *,
        user_id: UUID,
        cluster_id: UUID,
        warning_helpful: bool | None,
        helped_recognize_scam: bool | None,
        avoided_suspicious_action: bool | None,
    ) -> dict[str, Any]:
        return self._rpc(
            "upsert_crowdshield_feedback",
            {
                "p_user_id": str(user_id),
                "p_cluster_id": str(cluster_id),
                "p_warning_helpful": warning_helpful,
                "p_helped_recognize_scam": helped_recognize_scam,
                "p_avoided_suspicious_action": avoided_suspicious_action,
            },
        )

    def delete_user_contributions(self, *, user_id: UUID) -> dict[str, Any]:
        return self._rpc(
            "delete_user_crowdshield_contributions",
            {"p_user_id": str(user_id)},
        )

    def get_impact_stats(
        self,
        *,
        cluster_id: UUID | None,
        min_distinct_users: int,
    ) -> dict[str, Any]:
        return self._rpc(
            "get_crowdshield_impact_stats",
            {
                "p_cluster_id": str(cluster_id) if cluster_id else None,
                "p_min_distinct_users": max(min_distinct_users, 2),
            },
        )

    def get_public_stats(self, *, min_distinct_users: int) -> dict[str, Any]:
        return self._rpc(
            "get_crowdshield_public_stats",
            {"p_min_distinct_users": max(min_distinct_users, 2)},
        )

    def list_public_clusters(
        self,
        *,
        min_distinct_users: int,
        limit: int,
        offset: int,
    ) -> list[PublicClusterRow]:
        threshold = max(min_distinct_users, 2)
        rows = self._get(
            "crowdshield_clusters",
            {
                "select": _PUBLIC_CLUSTER_SELECT,
                "status": "eq.active",
                "distinct_users": f"gte.{threshold}",
                "order": "last_seen_at.desc",
                "limit": str(limit),
                "offset": str(offset),
            },
        )
        return [
            PublicClusterRow(
                id=UUID(str(r["id"])),
                scam_category=str(r["scam_category"]),
                risk_level=str(r["risk_level"]),
                tactic_signature=list(r.get("tactic_signature") or []),
                total_reports=int(r["total_reports"]),
                distinct_users=int(r["distinct_users"]),
                first_seen_at=_parse_dt(str(r["first_seen_at"])),
                last_seen_at=_parse_dt(str(r["last_seen_at"])),
            )
            for r in rows
        ]
