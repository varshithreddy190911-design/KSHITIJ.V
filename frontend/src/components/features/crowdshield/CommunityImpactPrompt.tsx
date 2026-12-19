import { AlertCircle, CheckCircle2, Loader2, MessageSquareHeart } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../../context/AuthContext";
import { ApiError } from "../../../services/api";
import { submitCrowdShieldFeedback } from "../../../services/crowdshield";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card } from "../../ui/Card";

interface CommunityImpactPromptProps {
  clusterId: string;
}

type AnswerValue = boolean | null;

interface QuestionDef {
  key: "warning_helpful" | "helped_recognize_scam" | "avoided_suspicious_action";
  label: string;
}

const QUESTIONS: QuestionDef[] = [
  { key: "warning_helpful", label: "Was this warning helpful?" },
  {
    key: "helped_recognize_scam",
    label: "Did PhishGuard help you recognize a potential scam?",
  },
  {
    key: "avoided_suspicious_action",
    label: "Did you avoid a suspicious action (clicking, paying, or sharing details)?",
  },
];

export function CommunityImpactPrompt({ clusterId }: CommunityImpactPromptProps) {
  const { user, session } = useAuth();
  const [answers, setAnswers] = useState<Record<QuestionDef["key"], AnswerValue>>({
    warning_helpful: null,
    helped_recognize_scam: null,
    avoided_suspicious_action: null,
  });
  const [submitting, setSubmitting] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function toggleAnswer(key: QuestionDef["key"], value: boolean) {
    setSaved(false);
    setError(null);
    setAnswers((prev) => ({
      ...prev,
      [key]: prev[key] === value ? null : value,
    }));
  }

  async function handleSubmit() {
    if (!session?.access_token) {
      setError("Please sign in to submit optional community feedback.");
      return;
    }
    if (
      answers.warning_helpful === null &&
      answers.helped_recognize_scam === null &&
      answers.avoided_suspicious_action === null
    ) {
      setError("Select Yes or No for at least one question before submitting.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await submitCrowdShieldFeedback(
        {
          cluster_id: clusterId,
          warning_helpful: answers.warning_helpful,
          helped_recognize_scam: answers.helped_recognize_scam,
          avoided_suspicious_action: answers.avoided_suspicious_action,
        },
        session.access_token,
      );
      setSaved(true);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Could not submit feedback right now. Please try again.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="border-slate-800 bg-navy-900" data-testid="community-impact-prompt">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-widest text-white sm:text-sm">
          <MessageSquareHeart className="h-4 w-4 text-teal-400" aria-hidden="true" />
          Optional Community Impact Feedback
        </h3>
        <Badge variant="neutral">All questions optional</Badge>
      </div>
      <p className="mt-2 text-xs leading-relaxed text-slate-400">
        Each question is counted independently with its own denominator. Skipping a question never
        skews the percentage, and totals stay hidden until at least 2 users answer that question.
      </p>

      {!user ? (
        <p className="mt-3 rounded-lg border border-slate-800 bg-navy-950 px-3.5 py-2.5 text-xs text-slate-300">
          <Link to="/login" className="font-semibold text-teal-400 hover:underline">
            Sign in
          </Link>{" "}
          to share optional feedback. Authentication prevents duplicate or manipulated votes — your
          identity is never shown publicly.
        </p>
      ) : (
        <div className="mt-4 space-y-2.5">
          {QUESTIONS.map((q) => {
            const current = answers[q.key];
            return (
              <div
                key={q.key}
                className="flex flex-col justify-between gap-2 rounded-lg border border-slate-800 bg-navy-950 p-3 sm:flex-row sm:items-center"
              >
                <span className="text-xs font-medium text-slate-200 sm:text-sm">{q.label}</span>
                <div className="flex shrink-0 gap-2" role="group" aria-label={q.label}>
                  <button
                    type="button"
                    aria-pressed={current === true}
                    onClick={() => toggleAnswer(q.key, true)}
                    className={`cursor-pointer rounded-md border px-3 py-1 font-mono text-xs font-semibold transition-colors ${
                      current === true
                        ? "border-emerald-400/60 bg-emerald-500/20 text-emerald-100"
                        : "border-slate-700 bg-navy-900 text-slate-300 hover:border-slate-500"
                    }`}
                  >
                    Yes
                  </button>
                  <button
                    type="button"
                    aria-pressed={current === false}
                    onClick={() => toggleAnswer(q.key, false)}
                    className={`cursor-pointer rounded-lg border px-3 py-1 text-xs font-semibold transition-colors ${
                      current === false
                        ? "border-rose-400/60 bg-rose-500/20 text-rose-100"
                        : "border-slate-700 bg-navy-900 text-slate-300 hover:border-slate-500"
                    }`}
                  >
                    No
                  </button>
                </div>
              </div>
            );
          })}

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-100"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {saved && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
              <span>
                Feedback saved. Updating your selection later replaces your previous vote instead of
                double-counting.
              </span>
            </div>
          )}

          <div className="flex justify-end">
            <Button
              size="sm"
              variant="secondary"
              disabled={submitting}
              onClick={() => void handleSubmit()}
            >
              {submitting ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  Saving…
                </>
              ) : saved ? (
                "Update Feedback"
              ) : (
                "Submit Feedback"
              )}
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}
