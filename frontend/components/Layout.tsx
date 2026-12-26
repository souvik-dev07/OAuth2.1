import React from 'react';
import { useLocation } from 'react-router-dom';
import { useOAuthParams } from '@/hooks/useOAuthParams';
import { InvalidRequest } from '@/components/InvalidRequest';
import { ThemeToggle } from './ThemeToggle';
import { BrandMark } from './BrandMark';
import { Toaster } from '@/components/ui/sonner';
import { TooltipProvider } from '@/components/ui/tooltip';

export const Layout = ({ children }: { children: React.ReactNode }) => {
  const location = useLocation();
  const { isValid } = useOAuthParams();

  const isAuthPage = location.pathname === '/auth';
  const isAccountPage = location.pathname.startsWith('/account');
  const hasOwnChrome = isAuthPage || isAccountPage || location.pathname === '/consent' || location.pathname === '/two-factor';

  if (isAuthPage && !isValid) {
    return <InvalidRequest reason="missing_params" />;
  }

  const showFloatingChrome = !hasOwnChrome;

  return (
    <TooltipProvider>
      <main className="min-h-dvh overflow-x-hidden w-full flex items-center justify-center relative bg-background text-foreground">
        {showFloatingChrome && (
          <div className="fixed top-4 right-4 z-50">
            <ThemeToggle />
          </div>
        )}

        {showFloatingChrome && (
          <div className="fixed top-4 left-4 z-50">
            <BrandMark />
          </div>
        )}

        <div key={location.pathname} className="z-10 w-full relative animate-content-reveal">
          {children}
        </div>
      </main>
      <Toaster />
    </TooltipProvider>
  );
};