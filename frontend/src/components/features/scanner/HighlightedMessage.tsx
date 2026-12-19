import type { EvidenceItem } from "../../../types/api";

interface HighlightedMessageProps {
  message: string;
  evidence: EvidenceItem[];
}

interface TextSegment {
  text: string;
  evidence?: EvidenceItem;
}

/**
 * Safely renders the submitted message with highlighted suspicious spans using
 * plain React text nodes (no dangerouslySetInnerHTML, safe against XSS).
 */
export function HighlightedMessage({ message, evidence }: HighlightedMessageProps) {
  const spans = evidence
    .filter(
      (item): item is EvidenceItem & { start_index: number; end_index: number } =>
        typeof item.start_index === "number" &&
        typeof item.end_index === "number" &&
        item.start_index >= 0 &&
        item.end_index > item.start_index &&
        item.end_index <= message.length,
    )
    .sort((a, b) => a.start_index - b.start_index || b.end_index - a.end_index);

  // Merge/skip overlapping spans so every character renders once.
  const segments: TextSegment[] = [];
  let cursor = 0;

  for (const span of spans) {
    if (span.start_index < cursor) continue;
    if (span.start_index > cursor) {
      segments.push({ text: message.slice(cursor, span.start_index) });
    }
    segments.push({
      text: message.slice(span.start_index, span.end_index),
      evidence: span,
    });
    cursor = span.end_index;
  }

  if (cursor < message.length) {
    segments.push({ text: message.slice(cursor) });
  }

  return (
    <div className="whitespace-pre-wrap break-words rounded-xl border border-blue-500/15 bg-navy-950/90 p-4 font-mono text-xs leading-relaxed text-slate-200 sm:text-sm">
      {segments.map((segment, index) => {
        if (!segment.evidence) {
          return <span key={index}>{segment.text}</span>;
        }
        const isInjection = segment.evidence.category === "prompt_injection";
        return (
          <mark
            key={index}
            title={segment.evidence.reason}
            className={`rounded px-1 py-0.5 font-medium underline decoration-2 underline-offset-2 ${
              isInjection
                ? "bg-amber-500/25 text-amber-100 decoration-amber-400"
                : "bg-rose-500/25 text-rose-100 decoration-rose-400"
            }`}
          >
            {segment.text}
          </mark>
        );
      })}
    </div>
  );
}
