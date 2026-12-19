import { RefreshCw, Server } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { env } from "../../config/env";
import { fetchHealth } from "../../services/api";
import type { HealthResponse } from "../../types/api";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { StatusDot } from "../ui/StatusDot";

type ConnectionState =
  | { status: "loading" }
  | { status: "online"; data: HealthResponse }
  | { status: "offline"; message: string };

export function ApiStatusBanner() {
  const [state, setState] = useState<ConnectionState>({ status: "loading" });

  const checkHealth = useCallback(async (signal?: AbortSignal) => {
    setState({ status: "loading" });
    try {
      const data = await fetchHealth(signal);
      setState({ status: "online", data });
    } catch (error) {
      if (signal?.aborted) return;
      const message =
        error instanceof Error ? error.message : "Could not reach backend API.";
      setState({ status: "offline", message });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void checkHealth(controller.signal);
    return () => controller.abort();
  }, [checkHealth]);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-navy-900">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <div className="flex items-center gap-2">
            <Server className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
            <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200">
              Backend API Health
            </h2>
          </div>

          {state.status === "loading" && (
            <Badge variant="neutral">
              <StatusDot tone="idle" pulse />
              Checking…
            </Badge>
          )}
          {state.status === "online" && (
            <Badge variant="success">
              <StatusDot tone="ok" pulse />
              Connected
            </Badge>
          )}
          {state.status === "offline" && (
            <Badge variant="warning">
              <StatusDot tone="warn" />
              Backend Offline
            </Badge>
          )}

          <span className="truncate font-mono text-[11px] text-slate-500">
            {state.status === "loading" && `${env.apiBaseUrl}/api/v1/health`}
            {state.status === "online" &&
              `${state.data.service} v${state.data.version} · ${state.data.environment}`}
            {state.status === "offline" &&
              `Unreachable (${env.apiBaseUrl}) — ${state.message}`}
          </span>
        </div>

        <Button
          variant="secondary"
          size="sm"
          onClick={() => void checkHealth()}
          disabled={state.status === "loading"}
          className="h-7 px-2.5 text-[11px]"
        >
          <RefreshCw
            className={`h-3 w-3 ${state.status === "loading" ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          Re-check
        </Button>
      </div>

      {state.status === "online" && (
        <div className="grid grid-cols-2 divide-y divide-slate-800 border-t border-slate-800 bg-navy-950/60 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
          <SubsystemCell label="REST API" value="Operational" tone="ok" />
          <SubsystemCell
            label="Scam Scanner"
            value={
              state.data.checks.ai_scanner === "mock_mode"
                ? "Mock Mode"
                : state.data.checks.ai_scanner === "ready"
                  ? "AI Ready"
                  : "Phase 2"
            }
            tone={
              state.data.checks.ai_scanner === "mock_mode"
                ? "warn"
                : state.data.checks.ai_scanner === "ready"
                  ? "ok"
                  : "idle"
            }
          />
          <SubsystemCell
            label="Auth & DB"
            value={state.data.checks.database === "ready" ? "Ready" : "Phase 3"}
            tone={state.data.checks.database === "ready" ? "ok" : "idle"}
          />
          <SubsystemCell
            label="URL Intel"
            value={
              state.data.checks.url_intelligence === "heuristic_only"
                ? "Heuristic"
                : state.data.checks.url_intelligence === "ready"
                  ? "Hybrid"
                  : "Phase 4"
            }
            tone={
              state.data.checks.url_intelligence === "heuristic_only"
                ? "warn"
                : state.data.checks.url_intelligence === "ready"
                  ? "ok"
                  : "idle"
            }
          />
          <SubsystemCell
            label="OCR Engine"
            value={
              state.data.checks.screenshot_ocr === "ready"
                ? "Ready"
                : state.data.checks.screenshot_ocr === "not_configured"
                  ? "No Binary"
                  : "Phase 5"
            }
            tone={
              state.data.checks.screenshot_ocr === "ready"
                ? "ok"
                : state.data.checks.screenshot_ocr === "not_configured"
                  ? "warn"
                  : "idle"
            }
          />
        </div>
      )}
    </div>
  );
}

function SubsystemCell({
  label,
  value,
  tone = "idle",
}: {
  label: string;
  value: string;
  tone?: "ok" | "warn" | "idle";
}) {
  const valueClass =
    tone === "ok"
      ? "text-emerald-300"
      : tone === "warn"
        ? "text-amber-300"
        : "text-slate-400";
  return (
    <div className="flex items-center justify-between gap-2 px-3.5 py-2 sm:flex-col sm:items-start sm:gap-0.5">
      <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <span className={`font-mono text-xs font-semibold ${valueClass}`}>{value}</span>
    </div>
  );
}
