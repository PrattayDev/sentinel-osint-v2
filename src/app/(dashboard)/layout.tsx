import { redirect } from "next/navigation";
import { getOptionalServerSession } from "@/lib/auth/session";
import { DashboardShell } from "@/components/layout/DashboardShell";

export default async function ProtectedDashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const user = await getOptionalServerSession();
  if (!user) {
    redirect("/login");
  }
  return <DashboardShell user={user}>{children}</DashboardShell>;
}
