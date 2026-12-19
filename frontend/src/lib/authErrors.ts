/**
 * Convert Supabase Auth errors into safe, user-friendly messages.
 * Avoids leaking raw internal details while keeping guidance actionable.
 */
export function formatAuthError(error: unknown): string {
  const message =
    error instanceof Error
      ? error.message
      : typeof error === "object" &&
          error !== null &&
          "message" in error &&
          typeof (error as { message?: unknown }).message === "string"
        ? (error as { message: string }).message
        : "";

  const normalized = message.toLowerCase();

  if (normalized.includes("invalid login credentials")) {
    return "Invalid email or password. Please check your details and try again.";
  }
  if (normalized.includes("email not confirmed")) {
    return "Please verify your email address before signing in. Check your inbox (and spam folder) for the verification link.";
  }
  if (normalized.includes("user already registered") || normalized.includes("already been registered")) {
    return "An account with this email already exists. Try signing in instead.";
  }
  if (normalized.includes("password should be at least") || normalized.includes("weak password")) {
    return "Please choose a stronger password (at least 8 characters).";
  }
  if (normalized.includes("invalid email") || normalized.includes("unable to validate email")) {
    return "Please enter a valid email address.";
  }
  if (normalized.includes("rate limit") || normalized.includes("too many requests") || normalized.includes("email rate limit")) {
    return "Too many attempts right now. Please wait a minute and try again.";
  }
  if (normalized.includes("fetch") || normalized.includes("network")) {
    return "Could not connect to the authentication service. Check your internet connection and try again.";
  }

  return message || "Something went wrong during authentication. Please try again.";
}
