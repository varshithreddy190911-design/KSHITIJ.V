import type { Session, User } from "@supabase/supabase-js";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { formatAuthError } from "../lib/authErrors";
import { isSupabaseConfigured, supabase } from "../lib/supabase";

export interface AuthActionResult {
  error: string | null;
}

export interface SignUpResult extends AuthActionResult {
  needsEmailVerification: boolean;
}

export interface AuthContextValue {
  user: User | null;
  session: Session | null;
  loading: boolean;
  isConfigured: boolean;
  signUp: (email: string, password: string) => Promise<SignUpResult>;
  signIn: (email: string, password: string) => Promise<AuthActionResult>;
  signOut: () => Promise<AuthActionResult>;
  resendVerification: (email: string) => Promise<AuthActionResult>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function getEmailRedirectUrl(): string {
  return `${window.location.origin}/auth/callback`;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(isSupabaseConfigured);

  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }

    let mounted = true;

    // Restore persisted session via Supabase SDK on initial mount.
    void supabase.auth
      .getSession()
      .then(({ data, error }) => {
        if (!mounted) return;
        if (error) {
          setSession(null);
          setUser(null);
        } else {
          setSession(data.session);
          setUser(data.session?.user ?? null);
        }
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });

    // Keep React state synchronized with sign-in, token refresh, verification, and sign-out.
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      if (!mounted) return;
      setSession(nextSession);
      setUser(nextSession?.user ?? null);
      setLoading(false);
    });

    return () => {
      mounted = false;
      subscription.unsubscribe();
    };
  }, []);

  const signUp = useCallback(
    async (email: string, password: string): Promise<SignUpResult> => {
      if (!supabase) {
        return {
          needsEmailVerification: false,
          error: "Authentication is not configured. Check your Supabase environment settings.",
        };
      }

      try {
        const { data, error } = await supabase.auth.signUp({
          email: email.trim(),
          password,
          options: {
            emailRedirectTo: getEmailRedirectUrl(),
          },
        });

        if (error) {
          return {
            needsEmailVerification: false,
            error: formatAuthError(error),
          };
        }

        // Supabase returns a null session when email confirmation is required (default).
        const needsEmailVerification = !data.session;
        return { needsEmailVerification, error: null };
      } catch (err) {
        return {
          needsEmailVerification: false,
          error: formatAuthError(err),
        };
      }
    },
    [],
  );

  const signIn = useCallback(
    async (email: string, password: string): Promise<AuthActionResult> => {
      if (!supabase) {
        return {
          error: "Authentication is not configured. Check your Supabase environment settings.",
        };
      }

      try {
        const { error } = await supabase.auth.signInWithPassword({
          email: email.trim(),
          password,
        });

        if (error) {
          return { error: formatAuthError(error) };
        }
        return { error: null };
      } catch (err) {
        return { error: formatAuthError(err) };
      }
    },
    [],
  );

  const signOut = useCallback(async (): Promise<AuthActionResult> => {
    if (!supabase) {
      return { error: null };
    }

    try {
      const { error } = await supabase.auth.signOut();
      if (error) {
        return { error: formatAuthError(error) };
      }
      return { error: null };
    } catch (err) {
      return { error: formatAuthError(err) };
    }
  }, []);

  const resendVerification = useCallback(
    async (email: string): Promise<AuthActionResult> => {
      if (!supabase) {
        return {
          error: "Authentication is not configured. Check your Supabase environment settings.",
        };
      }

      try {
        const { error } = await supabase.auth.resend({
          type: "signup",
          email: email.trim(),
          options: {
            emailRedirectTo: getEmailRedirectUrl(),
          },
        });

        if (error) {
          return { error: formatAuthError(error) };
        }
        return { error: null };
      } catch (err) {
        return { error: formatAuthError(err) };
      }
    },
    [],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      session,
      loading,
      isConfigured: isSupabaseConfigured,
      signUp,
      signIn,
      signOut,
      resendVerification,
    }),
    [user, session, loading, signUp, signIn, signOut, resendVerification],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an <AuthProvider>.");
  }
  return ctx;
}
