import type { RiskLevel } from "../../types/api";

interface RiskGaugeProps {
  score: number;
  level: RiskLevel;
  ariaLabel?: string;
}

const gaugeColors: Record<RiskLevel, { stroke: string; text: string; track: string }> = {
  LOW: { stroke: "#2dd4bf", text: "text-teal-300", track: "#1e293b" },
  MEDIUM: { stroke: "#f59e0b", text: "text-amber-300", track: "#1e293b" },
  HIGH: { stroke: "#f43f5e", text: "text-rose-300", track: "#1e293b" },
  INCONCLUSIVE: { stroke: "#94a3b8", text: "text-slate-300", track: "#1e293b" },
};

/**
 * Precision SVG semi-circular heuristic risk gauge (0–100).
 * Visualizes rule-based indicator weight — never a statistically calibrated probability.
 */
export function RiskGauge({
  score,
  level,
  ariaLabel = "Heuristic risk score out of 100",
}: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const palette = gaugeColors[level];

  const radius = 58;
  const cx = 76;
  const cy = 74;
  // Semi-circle circumference (180 degrees)
  const arcLength = Math.PI * radius;
  const dashOffset = arcLength * (1 - clamped / 100);

  return (
    <div
      className="flex flex-col items-center"
      role="progressbar"
      aria-valuenow={clamped}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={ariaLabel}
    >
      <svg
        viewBox="0 0 152 86"
        className="h-24 w-44 overflow-visible sm:h-28 sm:w-48"
        aria-hidden="true"
      >
        {/* Background track */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke={palette.track}
          strokeWidth="10"
          strokeLinecap="butt"
        />
        {/* Calibrated threshold tick markers (30 and 60) */}
        {[30, 60].map((tick) => {
          const angle = Math.PI * (1 - tick / 100);
          const x1 = cx + (radius - 7) * Math.cos(angle);
          const y1 = cy - (radius - 7) * Math.sin(angle);
          const x2 = cx + (radius + 7) * Math.cos(angle);
          const y2 = cy - (radius + 7) * Math.sin(angle);
          return (
            <line
              key={tick}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke="#475569"
              strokeWidth="1.5"
            />
          );
        })}
        {/* Active risk arc */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke={palette.stroke}
          strokeWidth="10"
          strokeLinecap="butt"
          strokeDasharray={arcLength}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 450ms cubic-bezier(0.22, 1, 0.36, 1)" }}
        />
        {/* Scale labels */}
        <text x="14" y="85" className="fill-slate-500 font-mono text-[9px]">
          0
        </text>
        <text x="130" y="85" className="fill-slate-500 font-mono text-[9px]">
          100
        </text>
      </svg>

      <div className="-mt-11 flex items-baseline gap-1.5 text-center sm:-mt-12">
        <span className="font-mono text-4xl font-extrabold tracking-tight text-white tabular-nums">
          {clamped}
        </span>
        <span className="font-mono text-xs text-slate-400">/ 100</span>
      </div>
      <span className={`mt-1 font-mono text-[10px] font-semibold uppercase tracking-widest ${palette.text}`}>
        Heuristic Index
      </span>
    </div>
  );
}
