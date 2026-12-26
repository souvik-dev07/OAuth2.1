import type { ReactNode } from "react";
import { Link, NavLink } from "react-router-dom";
import { ArrowLeft, ArrowLeftRight } from "lucide-react";
import { BrandMark } from "./BrandMark";
import { ThemeToggle } from "./ThemeToggle";
import { Button } from "./ui/button";

export type AccountSection = "security" | "profile" | "privacy" | "data";

interface AccountShellProps {
  activeSection: AccountSection;
  title?: string;
  subtitle?: string;
  accountLabel?: string;
  userId?: string;
  onSwitchAccount?: () => void;
  children: ReactNode;
}

export function AccountShell({
  activeSection,
  title,
  subtitle,
  accountLabel,
  userId,
  onSwitchAccount,
  children,
}: AccountShellProps) {
  const isHome = activeSection === "security";

  return (
    <div className="min-h-dvh w-full bg-background text-foreground flex flex-col">
      <header
        className="sticky top-0 z-30 w-full border-b border-border bg-card/95 backdrop-blur-sm"
      >
        <div className="w-full max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            {!isHome && (
              <Link
                to="/account"
                className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-muted/70 transition-colors"
              >
                <ArrowLeft className="size-3.5" />
                <span className="hidden sm:inline">Account</span>
              </Link>
            )}
            <Link to="/account" className="inline-flex items-center shrink-0 focus:outline-none">
              <BrandMark />
            </Link>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onSwitchAccount && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 text-xs transition-[background-color,border-color,transform] duration-150 active:scale-[0.98]"
                onClick={onSwitchAccount}
              >
                <ArrowLeftRight className="size-3.5 mr-1.5" />
                <span className="hidden sm:inline">Switch account</span>
                <span className="sm:hidden">Switch</span>
              </Button>
            )}
            <ThemeToggle />
          </div>
        </div>
        <nav
          aria-label="Account navigation"
          className="w-full max-w-4xl mx-auto px-4 sm:px-6 flex items-center gap-5 overflow-x-auto"
        >
          {([
            { to: "/account", label: "Overview", end: true },
            { to: "/account/profile", label: "Personal info", end: false },
            { to: "/account/privacy", label: "Privacy", end: false },
            { to: "/account/data", label: "Export & delete", end: false },
          ] as const).map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `shrink-0 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                  isActive
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </header>

      <main className="flex-1 w-full max-w-4xl mx-auto px-4 sm:px-6 py-6 sm:py-8">
        <div key={activeSection} className="w-full animate-content-reveal space-y-6">
          {!isHome && title && (
            <div className="space-y-1">
              <h1 className="font-heading text-xl sm:text-2xl font-semibold tracking-tight text-foreground">
                {title}
              </h1>
              {subtitle && (
                <p className="text-xs sm:text-sm text-muted-foreground">{subtitle}</p>
              )}
            </div>
          )}
          {children}
        </div>
      </main>

      {(accountLabel || userId) && (
        <footer className="w-full border-t border-border/60 py-4 mt-auto">
          <div className="w-full max-w-4xl mx-auto px-4 sm:px-6 flex items-center justify-between flex-wrap gap-2 text-xs text-muted-foreground">
            {accountLabel && (
              <span data-testid="dashboard-account-label">
                Signed in as <span className="font-medium text-foreground">{accountLabel}</span>
              </span>
            )}
            {userId && (
              <span className="font-mono text-xs tabular-nums" data-testid="dashboard-user-id">
                Subject: {userId}
              </span>
            )}
          </div>
        </footer>
      )}
    </div>
  );
}

/**
 * Centered standalone frame for solo account-chooser and recovery/outage views.
 * Keeps BrandMark, ThemeToggle, and card alignment consistent across every screen size.
 */
export function AccountCenteredFrame({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-dvh w-full bg-background text-foreground flex flex-col">
      <header className="w-full">
        <div className="w-full max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <Link to="/account" className="inline-flex items-center shrink-0 focus:outline-none">
            <BrandMark />
          </Link>
          <ThemeToggle />
        </div>
      </header>
      <main className="flex-1 w-full flex items-center justify-center px-4 sm:px-6 pb-12 pt-4">
        <div className="w-full max-w-md mx-auto animate-content-reveal">
          {children}
        </div>
      </main>
    </div>
  );
}
