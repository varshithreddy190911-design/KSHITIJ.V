import { RefreshCw, Server } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { env } from "../../config/env";
import { fetchHealth } from "../../services/api";
import type { HealthResponse } from "../../types/api";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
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
    <Card className="border-blue-500/25">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-blue-500/25 bg-navy-850 text-sky-400">
            <Server className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-white sm:text-base">
                Backend API Health
              </h2>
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
            </div>
            <p className="mt-1 text-xs text-slate-400 sm:text-sm">
              {state.status === "loading" && `Contacting ${env.apiBaseUrl}/api/v1/health…`}
              {state.status === "online" &&
                `${state.data.service} v${state.data.version} · ${state.data.phase} (${state.data.environment})`}
              {state.status === "offline" &&
                `Start the FastAPI server to enable live health checks (${env.apiBaseUrl}/api/v1/health). Detail: ${state.message}`}
            </p>
          </div>
        </div>

        <Button
          variant="secondary"
          size="sm"
          onClick={() => void checkHealth()}
          disabled={state.status === "loading"}
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${state.status === "loading" ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          Re-check
        </Button>
      </div>

      {state.status === "online" && (
        <div className="mt-4 grid grid-cols-2 gap-2.5 border-t border-blue-500/15 pt-4 sm:grid-cols-5">
          <SubsystemTile label="REST API" value="Operational" tone="ok" />
          <SubsystemTile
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
          <SubsystemTile
            label="Auth & DB"
            value={state.data.checks.database === "ready" ? "Ready" : "Phase 3"}
            tone={state.data.checks.database === "ready" ? "ok" : "idle"}
          />
          <SubsystemTile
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
          <SubsystemTile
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
    </Card>
  );
}

function SubsystemTile({
  label,
  value,
  tone = "idle",
}: {
  label: string;
  value: string;
  tone?: "ok" | "warn" | "idle";
}) {
  const toneClass =
    tone === "ok"
      ? "text-emerald-300"
      : tone === "warn"
        ? "text-amber-300"
        : "text-slate-300";
  return (
    <div className="rounded-xl border border-blue-500/10 bg-navy-950/70 px-3 py-2">
      <p className="text-[11px] text-slate-400">{label}</p>
      <p className={`mt-0.5 text-xs font-semibold ${toneClass}`}>{value}</p>
    </div>
  );
}
