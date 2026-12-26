import * as React from "react"
import { NavLink, useLocation } from "react-router-dom"
import { useSession } from "@/lib/auth-client"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { Terminal } from "lucide-react"
import { BrandMark } from "@/components/BrandMark"

const navItems = [
  {
    to: '/admin',
    label: 'Overview',
    end: true,
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="3" width="7" height="7" rx="1.5" />
        <rect x="14" y="3" width="7" height="7" rx="1.5" />
        <rect x="14" y="14" width="7" height="7" rx="1.5" />
        <rect x="3" y="14" width="7" height="7" rx="1.5" />
      </svg>
    ),
  },
  {
    to: '/admin/clients',
    label: 'Applications',
    end: false,
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
        <polyline points="3.29 7 12 12 20.71 7" />
        <line x1="12" y1="22" x2="12" y2="12" />
      </svg>
    ),
  },
  {
    to: '/admin/logs',
    label: 'Audit logs',
    end: false,
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
        <line x1="16" y1="13" x2="8" y2="13" />
        <line x1="16" y1="17" x2="8" y2="17" />
        <polyline points="10 9 9 9 8 9" />
      </svg>
    ),
  },
  {
    to: '/admin/security',
    label: 'Security',
    end: false,
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
    ),
  },
  {
    to: '/admin/setup',
    label: 'Setup & docs',
    end: false,
    icon: <Terminal className="size-[18px]" strokeWidth={1.75} />,
  },
];

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const { data: session } = useSession();
  const location = useLocation();
  const { state: sidebarState, openMobile } = useSidebar();
  const user = session?.user as { twoFactorEnabled?: boolean } | undefined;
  const isTwoFactorOff = Boolean(user && user.twoFactorEnabled !== true);

  const activeIndex = React.useMemo(() => {
    const path = location.pathname.toLowerCase();
    const idx = navItems.findIndex((item) =>
      item.end ? path === item.to.toLowerCase() : path.startsWith(item.to.toLowerCase())
    );
    return idx;
  }, [location.pathname]);

  const menuRef = React.useRef<HTMLUListElement>(null);
  const itemRefs = React.useRef<(HTMLAnchorElement | null)[]>([]);
  const [indicatorStyle, setIndicatorStyle] = React.useState<{ top: number; height: number; ready: boolean }>({
    top: 0,
    height: 44,
    ready: false,
  });

  const updateIndicator = React.useCallback(() => {
    if (activeIndex < 0) {
      setIndicatorStyle((prev) => (prev.ready ? { ...prev, ready: false } : prev));
      return;
    }
    const menuEl = menuRef.current;
    const targetEl = itemRefs.current[activeIndex];
    if (menuEl && targetEl) {
      const menuRect = menuEl.getBoundingClientRect();
      const targetRect = targetEl.getBoundingClientRect();
      setIndicatorStyle({
        top: targetRect.top - menuRect.top,
        height: targetRect.height,
        ready: true,
      });
    }
  }, [activeIndex]);

  React.useLayoutEffect(() => {
    updateIndicator();

    const menuEl = menuRef.current;
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && menuEl) {
      observer = new ResizeObserver(() => {
        updateIndicator();
      });
      observer.observe(menuEl);
    }

    const handleResize = () => updateIndicator();
    window.addEventListener('resize', handleResize);

    return () => {
      observer?.disconnect();
      window.removeEventListener('resize', handleResize);
    };
  }, [updateIndicator, sidebarState, openMobile]);

  return (
    <Sidebar variant="inset" className="w-[264px] p-2 sm:p-3 bg-sidebar" {...props}>
      <SidebarHeader className="h-[72px] flex items-center justify-start px-4">
        <BrandMark size="default" showBadge />
      </SidebarHeader>

      <SidebarContent className="p-3">
        <SidebarGroup>
          <div className="px-3 pb-2 pt-1 font-mono text-[10px] uppercase tracking-wider text-muted-foreground/80 font-medium">
            Management
          </div>
          <SidebarMenu ref={menuRef} className="relative gap-1.5">
            {/* Traveling Active Indicator Pill (220ms duration with ease-emphasis GPU transform) */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute left-0 right-0 top-0 rounded-lg bg-sidebar-accent shadow-2xs transition-[transform,height,opacity] duration-220 ease-emphasis will-change-transform motion-reduce:transition-none motion-reduce:transform-none"
              style={{
                transform: `translateY(${indicatorStyle.top}px) translateZ(0)`,
                height: `${indicatorStyle.height}px`,
                opacity: indicatorStyle.ready && activeIndex >= 0 ? 1 : 0,
              }}
            >
              {/* Vertical brand mark pill */}
              <div className="absolute left-1.5 top-1/2 -translate-y-1/2 w-1 h-5 rounded-full bg-sidebar-primary transition-colors duration-140" />
            </div>

            {navItems.map(({ to, label, end, icon }, idx) => (
              <SidebarMenuItem key={to} className="relative z-10">
                <NavLink
                  ref={(el) => {
                    itemRefs.current[idx] = el;
                  }}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `group relative flex items-center gap-3 px-3.5 h-11 rounded-lg text-sm font-sans transition-colors duration-140 ease-standard active:scale-[0.99] outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring focus-visible:ring-offset-2 focus-visible:ring-offset-sidebar ${
                      isActive
                        ? 'text-sidebar-accent-foreground font-medium'
                        : 'text-sidebar-foreground/75 hover:text-sidebar-foreground'
                    }`
                  }
                >
                  <span className="shrink-0 opacity-80 group-hover:opacity-100 transition-opacity pl-1">
                    {icon}
                  </span>
                  <span>{label}</span>
                </NavLink>
              </SidebarMenuItem>
            ))}
          </SidebarMenu>
        </SidebarGroup>
      </SidebarContent>

      {isTwoFactorOff && (
        <SidebarFooter className="p-3 mt-auto">
          <div className="relative overflow-hidden rounded-xl border border-sidebar-border bg-card p-3.5 text-card-foreground shadow-2xs transition-colors duration-140 dark:bg-card/70 dark:border-sidebar-border/80">
            <svg
              aria-hidden="true"
              className="absolute inset-0 w-full h-full opacity-[0.04] dark:opacity-[0.07] pointer-events-none text-foreground"
              viewBox="0 0 200 120"
              preserveAspectRatio="none"
            >
              <path
                d="M0,20 Q50,60 100,20 T200,30 M0,50 Q70,90 130,40 T200,60 M0,80 Q40,110 110,70 T200,90"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
              />
            </svg>
            <div className="relative z-10 flex flex-col gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <svg className="size-3.5 text-warning shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  <line x1="12" y1="8" x2="12" y2="12" />
                  <line x1="12" y1="16" x2="12.01" y2="16" />
                </svg>
                <span>Security notice</span>
              </div>
              <p className="text-xs text-muted-foreground leading-snug">
                Two-factor is off. This account can change credentials for every application.
              </p>
              <NavLink
                to="/admin/security"
                className="mt-1 inline-flex items-center justify-center h-8 px-4 rounded-full bg-primary text-primary-foreground text-xs font-semibold hover:opacity-90 active:scale-[0.99] transition-all shadow-2xs"
              >
                Turn on two-factor
              </NavLink>
            </div>
          </div>
        </SidebarFooter>
      )}
    </Sidebar>
  )
}
