"use client";

import React, { useEffect, useState } from "react";
import { Trash2, AlertTriangle } from "lucide-react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function NetworkIntelligencePage() {
  const [assets, setAssets] = useState<Array<Record<string, unknown>>>([]);
  const [assetType, setAssetType] = useState<"domain" | "ip" | "cidr" | "url">("ip");
  const [assetValue, setAssetValue] = useState("");
  const [attestation, setAttestation] = useState("");
  const [assetError, setAssetError] = useState<string | null>(null);

  async function loadAssets() {
    const res = await fetch("/api/assets");
    if (res.ok) {
      const d = await res.json();
      setAssets(d.assets ?? []);
    }
  }

  useEffect(() => {
    loadAssets();
  }, []);

  async function handleAddAsset(e: React.FormEvent) {
    e.preventDefault();
    setAssetError(null);
    const res = await fetch("/api/assets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        assetType,
        assetValue,
        ownershipAttestation: attestation,
      }),
    });
    if (res.ok) {
      setAssetValue("");
      setAttestation("");
      loadAssets();
    } else {
      const d = await res.json().catch(() => ({}));
      setAssetError(d.error || "Failed to register authorized asset.");
    }
  }

  async function handleDeleteAsset(id: string) {
    setAssetError(null);
    const res = await fetch(`/api/assets?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok) {
      loadAssets();
    } else {
      const d = await res.json().catch(() => ({}));
      setAssetError(d.error || "Failed to remove authorized asset.");
    }
  }

  return (
    <div className="space-y-8">
      <InvestigationWorkbench
        heading="IP, BGP Prefix & Network Intelligence"
        description="Public IPv4/IPv6 validation, RIR RDAP allocation & registrant blocks, RIPEstat BGP prefix & originating ASN lookup, reverse DNS (PTR), coarse GeoIP estimate, AbuseIPDB, and passive Shodan/Censys host observations. Arbitrary active port scanning is disabled by policy."
        lockedTargetType="ip"
        placeholder="1.1.1.1 or 2606:4700:4700::1111"
      />

      {/* NET-12: Authorized Asset Inventory */}
      <div className="rounded-2xl border border-border bg-card p-6 space-y-4 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-foreground">
            Authorized Asset Inventory Scope (NET-12)
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Register verified organization-owned assets with written scope attestation for passive
            monitoring.
          </p>
        </div>

        {assetError && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
          >
            <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400 shrink-0" />
            <span>{assetError}</span>
          </div>
        )}

        <form onSubmit={handleAddAsset} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <select
            value={assetType}
            onChange={(e) => setAssetType(e.target.value as "domain" | "ip" | "cidr" | "url")}
            className="md:col-span-2 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-medium focus:border-amber-500 focus:outline-none"
          >
            <option value="ip">IP</option>
            <option value="cidr">CIDR</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
          </select>
          <input
            type="text"
            required
            value={assetValue}
            onChange={(e) => setAssetValue(e.target.value)}
            placeholder="203.0.113.10 or corp-asset.example.org"
            className="md:col-span-4 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-mono focus:border-amber-500 focus:outline-none"
          />
          <input
            type="text"
            required
            minLength={5}
            value={attestation}
            onChange={(e) => setAttestation(e.target.value)}
            placeholder="Authorization ticket / ownership attestation (e.g., SOC-AUTH-2026-04)"
            className="md:col-span-4 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
          <button
            type="submit"
            className="md:col-span-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            Register Asset
          </button>
        </form>

        {assets.length > 0 && (
          <div className="divide-y divide-border text-sm">
            {assets.map((a) => (
              <div key={String(a.id)} className="py-2.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-mono text-xs font-bold uppercase text-amber-800 dark:text-amber-300 mr-2">
                    [{String(a.asset_type)}]
                  </span>
                  <span className="font-mono font-semibold">{String(a.asset_value)}</span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="text-xs text-muted-foreground truncate max-w-md">
                    {String(a.ownership_attestation)}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleDeleteAsset(String(a.id))}
                    className="rounded-md p-1.5 text-muted-foreground hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-500/15 dark:hover:text-red-300"
                    aria-label="Delete authorized asset"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
