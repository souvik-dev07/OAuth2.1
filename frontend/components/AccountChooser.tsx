import React from "react";
import { Button } from "@/components/ui/button";
import { ChevronRight, LogOut, Plus } from "lucide-react";

export interface BrowserAccountEntry {
  entryId: string;
  status: "active" | "signed_out";
  label: string;
  addedAt?: string;
  lastUsedAt?: string;
}

interface AccountChooserProps {
  accounts: BrowserAccountEntry[];
  selectingEntryId: string | null;
  signingOutEntryId: string | null;
  error: string | null;
  onSelectAccount: (entryId: string) => void;
  onSignOutAccount: (entryId: string) => void;
  onSignInAgain: () => void;
  onUseAnotherAccount: () => void;
}

function getInitials(label: string): string {
  const clean = label.trim();
  if (!clean) return "?";
  const local = clean.split("@")[0] || clean;
  const parts = local.split(/[._\s-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return local.slice(0, 2).toUpperCase();
}

function formatLastUsed(iso?: string): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export const AccountChooser: React.FC<AccountChooserProps> = ({
  accounts,
  selectingEntryId,
  signingOutEntryId,
  error,
  onSelectAccount,
  onSignOutAccount,
  onSignInAgain,
  onUseAnotherAccount,
}) => {
  const busy = Boolean(selectingEntryId || signingOutEntryId);

  return (
    <div className="space-y-5">
      <div className="space-y-1.5">
        <h2 className="font-heading text-xl font-semibold tracking-tight text-foreground">
          Choose an account
        </h2>
        <p className="font-sans text-xs sm:text-sm text-muted-foreground leading-relaxed">
          Select an account in this browser to continue, or add another account.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          {error}
        </div>
      )}

      {accounts.length > 0 && (
        <div
          data-testid="chooser-list"
          className="rounded-xl border border-border bg-card divide-y divide-border overflow-hidden"
        >
          {accounts.map((acc) => {
            const initials = getInitials(acc.label);
            const lastUsed = formatLastUsed(acc.lastUsedAt);

            if (acc.status === "active") {
              const isSelecting = selectingEntryId === acc.entryId;
              const isSigningOut = signingOutEntryId === acc.entryId;

              return (
                <div
                  key={acc.entryId}
                  className="flex items-center gap-2 px-3.5 py-2.5 hover:bg-secondary/40 transition-colors"
                >
                  <button
                    type="button"
                    data-testid={`choose-account-${acc.label}`}
                    disabled={busy}
                    onClick={() => onSelectAccount(acc.entryId)}
                    className="flex-1 min-w-0 flex items-center gap-3 text-left py-1 px-1 rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
                  >
                    <span
                      aria-hidden="true"
                      className="size-10 rounded-xl bg-primary/12 border border-primary/25 text-primary font-heading font-semibold text-xs flex items-center justify-center shrink-0"
                    >
                      {initials}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block font-sans text-sm font-medium text-foreground truncate">
                        {acc.label}
                      </span>
                      <span className="flex items-center gap-1.5 font-sans text-xs text-muted-foreground mt-0.5">
                        <span
                          aria-hidden="true"
                          className="size-1.5 rounded-full bg-success shrink-0"
                        />
                        <span>{isSelecting ? "Continuing..." : "Signed in"}</span>
                        {lastUsed && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="tabular-nums">Used {lastUsed}</span>
                          </>
                        )}
                      </span>
                    </span>
                    <ChevronRight className="size-4 text-muted-foreground shrink-0" />
                  </button>

                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    data-testid={`signout-account-${acc.label}`}
                    disabled={busy}
                    onClick={() => onSignOutAccount(acc.entryId)}
                    title={`Sign out ${acc.label}`}
                    className="shrink-0 h-8 px-2.5 text-xs text-muted-foreground hover:text-destructive"
                  >
                    <LogOut className="size-3.5 mr-1.5" />
                    {isSigningOut ? "Signing out..." : "Sign out"}
                  </Button>
                </div>
              );
            }

            return (
              <div
                key={acc.entryId}
                data-testid={`signedout-account-${acc.label}`}
                className="flex items-center justify-between gap-3 px-4 py-3 bg-secondary/10"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span
                    aria-hidden="true"
                    className="size-10 rounded-xl bg-muted border border-border text-muted-foreground font-heading font-semibold text-xs flex items-center justify-center shrink-0"
                  >
                    {initials}
                  </span>
                  <div className="min-w-0">
                    <p className="font-sans text-sm font-medium text-muted-foreground truncate">
                      {acc.label}
                    </p>
                    <p className="font-sans text-xs text-muted-foreground mt-0.5">
                      Signed out
                    </p>
                  </div>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-8 shrink-0 text-xs"
                  onClick={onSignInAgain}
                >
                  Sign in again
                </Button>
              </div>
            );
          })}
        </div>
      )}

      <Button
        type="button"
        variant="outline"
        className="w-full h-10 justify-center text-xs sm:text-sm"
        onClick={onUseAnotherAccount}
      >
        <Plus className="size-4 mr-2" />
        Use another account
      </Button>
    </div>
  );
};
