import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { ArrowLeftRight, Database, Lock, Shield, User } from "lucide-react";
import { BrandMark } from "./BrandMark";
import { ThemeToggle } from "./ThemeToggle";
import { Button } from "./ui/button";
import { cn } from "@/lib/utils";

export type AccountSection = "security" | "profile" | "privacy" | "data";

interface AccountShellProps {
  activeSection: AccountSection;
  title: string;
  subtitle?: string;
  accountLabel?: string;
  userId?: string;
  onSwitchAccount?: () => void;
  children: ReactNode;
}

const NAV_ITEMS: Array<{
  id: AccountSection;
  to: string;
  label: string;
  icon: typeof Shield;
  testId?: string;
}> = [
  { id: "security", to: "/account", label: "Security & Activity", icon: Shield },
  { id: "profile", to: "/account/profile", label: "Profile", icon: User, testId: "edit-profile-link" },
  { id: "privacy", to: "/account/privacy", label: "Privacy", icon: Lock, testId: "privacy-link" },
  { id: "data", to: "/account/data", label: "Data & Export", icon: Database, testId: "data-link" },
];

export function AccountShell({
  activeSection,
  title,
  subtitle,
  accountLabel,
  userId,
  onSwitchAccount,
  children,
}: AccountShellProps) {
  return (
    <div className="min-h-dvh bg-background text-foreground flex flex-col">
      <header className="sticky top-0 z-30 border-b border-border bg-card">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 pt-4 pb-3 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <BrandMark />
              <div className="h-5 w-px bg-border hidden sm:block" aria-hidden="true" />
              <div className="min-w-0">
                <h1 className="font-heading text-lg sm:text-xl font-semibold tracking-tight text-foreground truncate">
                  {title}
                </h1>
                {subtitle && (
                  <p className="text-xs text-muted-foreground truncate">{subtitle}</p>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {onSwitchAccount && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-8 text-xs"
                  onClick={onSwitchAccount}
                >
                  <ArrowLeftRight className="size-3.5 mr-1.5" />
                  <span className="hidden sm:inline">Switch account in this tab</span>
                  <span className="sm:hidden">Switch</span>
                </Button>
              )}
              <ThemeToggle />
            </div>
          </div>

          {(accountLabel || userId) && (
            <div className="flex items-center gap-2.5 flex-wrap text-xs text-muted-foreground">
              {accountLabel && (
                <span data-testid="dashboard-account-label">
                  Signed in as <span className="font-medium text-foreground">{accountLabel}</span>
                </span>
              )}
              {accountLabel && userId && <span aria-hidden="true">·</span>}
              {userId && (
                <span className="font-mono text-[11px]" data-testid="dashboard-user-id">
                  Subject: {userId}
                </span>
              )}
            </div>
          )}
        </div>

        <nav
          aria-label="Account sections"
          className="max-w-5xl mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto border-t border-border/60"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = item.id === activeSection;
            return (
              <Link
                key={item.id}
                to={item.to}
                data-testid={item.testId}
                aria-current={isActive ? "page" : undefined}
                className={cn(
                  "inline-flex items-center gap-2 px-3 py-2.5 text-xs font-medium whitespace-nowrap border-b-2 transition-colors",
                  isActive
                    ? "text-foreground border-primary"
                    : "text-muted-foreground border-transparent hover:text-foreground"
                )}
              >
                <Icon className="size-3.5" />
                {item.label}
              </Link>
            );
          })}
        </nav>
      </header>

      <main className="flex-1 w-full max-w-5xl mx-auto px-4 sm:px-6 py-8">
        {children}
      </main>
    </div>
  );
}
