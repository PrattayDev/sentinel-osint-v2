"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  Activity,
  Search,
  FolderKanban,
  UserCheck,
  Globe,
  Network,
  Compass,
  Share2,
  ShieldAlert,
  FileSearch,
  Building2,
  GitFork,
  Bookmark,
  FileSpreadsheet,
  PlugZap,
  Settings,
  Briefcase,
  LogOut,
  Menu,
  X,
  Sun,
  Moon,
  Shield,
} from "lucide-react";
import { cn } from "@/lib/utils";
import type { AuthenticatedUser } from "@/lib/auth/session";

interface NavItem {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  group: "Core" | "Intelligence Modules" | "Analysis & Governance";
  children?: Array<{ label: string; href: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { label: "Overview", href: "/", icon: Activity, group: "Core" },
  { label: "Universal Search", href: "/search", icon: Search, group: "Core" },
  {
    label: "Investigations",
    href: "/investigations",
    icon: FolderKanban,
    group: "Core",
    children: [{ label: "Case Workspace", href: "/cases" }],
  },
  { label: "Identity Intelligence", href: "/identity", icon: UserCheck, group: "Intelligence Modules" },
  { label: "Domain Intelligence", href: "/domain", icon: Globe, group: "Intelligence Modules" },
  { label: "Network Intelligence", href: "/network", icon: Network, group: "Intelligence Modules" },
  { label: "Web Intelligence", href: "/web", icon: Compass, group: "Intelligence Modules" },
  { label: "Social Intelligence", href: "/social", icon: Share2, group: "Intelligence Modules" },
  { label: "Threat Intelligence", href: "/threat", icon: ShieldAlert, group: "Intelligence Modules" },
  { label: "Image & Document Intel", href: "/media", icon: FileSearch, group: "Intelligence Modules" },
  { label: "Organization Intelligence", href: "/organization", icon: Building2, group: "Intelligence Modules" },
  { label: "Investigation Graph", href: "/graph", icon: GitFork, group: "Analysis & Governance" },
  { label: "Evidence Library", href: "/evidence", icon: Bookmark, group: "Analysis & Governance" },
  { label: "Reports", href: "/reports", icon: FileSpreadsheet, group: "Analysis & Governance" },
  { label: "Integrations", href: "/integrations", icon: PlugZap, group: "Analysis & Governance" },
  { label: "Settings", href: "/settings", icon: Settings, group: "Analysis & Governance" },
];

export function DashboardShell({
  user,
  children,
}: {
  user: AuthenticatedUser;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const { resolvedTheme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState("");

  useEffect(() => {
    setMounted(true);
  }, []);

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST" });
    router.push("/login");
    router.refresh();
  }

  function handleQuickSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!quickQuery.trim()) return;
    router.push(`/search?q=${encodeURIComponent(quickQuery.trim())}`);
  }

  const groups = ["Core", "Intelligence Modules", "Analysis & Governance"] as const;

  const sidebarContent = (
    <div className="flex h-full flex-col bg-card border-r border-border shadow-sm">
      <div className="flex items-center justify-between px-4 py-4 border-b border-border bg-gradient-to-r from-amber-50/90 via-yellow-50/60 to-transparent dark:from-amber-500/10 dark:via-transparent">
        <Link href="/" className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 text-stone-950 shadow-sm">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-base font-extrabold tracking-tight text-foreground">
              SENTINEL OSINT
            </div>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-800 dark:text-amber-300">
              Golden Intel Suite
            </div>
          </div>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden rounded-md p-1.5 text-muted-foreground hover:bg-secondary hover:text-foreground"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary Sidebar">
        {groups.map((group) => (
          <div key={group}>
            <div className="px-3 mb-2 text-xs font-bold uppercase tracking-wider text-amber-900/80 dark:text-amber-300/80">
              {group}
            </div>
            <ul className="space-y-1">
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                const Icon = item.icon;
                const active =
                  item.href === "/"
                    ? pathname === "/"
                    : pathname === item.href || pathname.startsWith(`${item.href}/`);
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={() => setMobileOpen(false)}
                      className={cn(
                        "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-all",
                        active
                          ? "bg-amber-100 text-amber-950 border border-amber-400 font-semibold shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                          : "text-foreground/80 hover:bg-secondary hover:text-foreground"
                      )}
                    >
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0",
                          active
                            ? "text-amber-700 dark:text-amber-300"
                            : "text-amber-700/75 dark:text-amber-400/75"
                        )}
                      />
                      <span className="truncate">{item.label}</span>
                    </Link>
                    {item.children && (
                      <ul className="ml-6 mt-1 space-y-1 border-l-2 border-amber-300/70 dark:border-amber-500/30 pl-3">
                        {item.children.map((sub) => {
                          const subActive =
                            pathname === sub.href || pathname.startsWith(`${sub.href}/`);
                          return (
                            <li key={sub.href}>
                              <Link
                                href={sub.href}
                                onClick={() => setMobileOpen(false)}
                                className={cn(
                                  "flex items-center gap-2 rounded-md px-2.5 py-1.5 text-xs transition-colors",
                                  subActive
                                    ? "bg-amber-100/80 text-amber-950 font-semibold dark:bg-amber-500/15 dark:text-amber-200"
                                    : "text-muted-foreground hover:bg-secondary/70 hover:text-foreground"
                                )}
                              >
                                <Briefcase className="h-3.5 w-3.5 text-amber-700 dark:text-amber-400" />
                                <span>{sub.label}</span>
                              </Link>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="border-t border-border p-3.5 space-y-2.5 bg-secondary/40">
        <div className="rounded-lg border border-border bg-card px-3 py-2.5 text-xs shadow-sm">
          <div className="text-sm font-semibold truncate text-foreground">
            {user.fullName || user.email}
          </div>
          <div className="text-xs font-mono text-muted-foreground truncate">{user.email}</div>
          <div className="mt-1.5 flex items-center justify-between text-[11px] font-mono font-semibold text-amber-800 dark:text-amber-300">
            <span>ROLE: {user.workspaceRole.toUpperCase()}</span>
            <span>{user.authBackend === "supabase" ? "SUPABASE" : "PG16-LOCAL"}</span>
          </div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-border bg-card px-3 py-2 text-xs font-semibold text-foreground hover:border-red-400 hover:bg-red-50 hover:text-red-800 dark:hover:bg-red-500/15 dark:hover:text-red-300 transition-colors"
        >
          <LogOut className="h-4 w-4" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-background sentinel-grid-bg">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:z-30 lg:flex lg:w-72 lg:flex-col">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-stone-950/60 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 w-72 max-w-[85vw] h-full">{sidebarContent}</div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex flex-1 flex-col lg:pl-72 min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-border bg-card/95 backdrop-blur px-4 lg:px-8 shadow-sm">
          <div className="flex items-center gap-3 flex-1 max-w-2xl">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden rounded-lg border border-border bg-background p-2 text-foreground hover:bg-secondary"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>

            <form onSubmit={handleQuickSearch} className="relative flex-1">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-amber-700 dark:text-amber-400" />
              <input
                type="text"
                value={quickQuery}
                onChange={(e) => setQuickQuery(e.target.value)}
                placeholder="Quick inspect: domain, IP, URL, email, SHA-256, username, or org..."
                aria-label="Quick universal indicator search"
                className="w-full rounded-lg border border-input bg-background pl-10 pr-24 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
              />
              <button
                type="submit"
                className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded-md bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 px-3 py-1 text-xs font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
              >
                Inspect
              </button>
            </form>
          </div>

          <div className="flex items-center gap-2.5">
            <Link
              href="/cases"
              className="hidden sm:inline-flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2 text-xs font-semibold text-amber-950 hover:bg-amber-100 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/25 transition-colors"
            >
              <Briefcase className="h-4 w-4 text-amber-700 dark:text-amber-300" />
              <span>Cases</span>
            </Link>
            <button
              type="button"
              onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background px-3 py-2 text-xs font-semibold text-foreground hover:bg-secondary transition-colors"
              aria-label="Toggle color theme"
              title="Switch between Bright Gold and Dark Gold"
            >
              {mounted && resolvedTheme === "dark" ? (
                <>
                  <Sun className="h-4 w-4 text-amber-400" />
                  <span className="hidden md:inline">Bright Gold</span>
                </>
              ) : (
                <>
                  <Moon className="h-4 w-4 text-amber-700" />
                  <span className="hidden md:inline">Dark Mode</span>
                </>
              )}
            </button>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-8 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
