import React, { useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Atom,
  CheckCircle2,
  Cpu,
  FileCode2,
  Layers,
  Network,
  RotateCcw,
  Search,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { DependencyGraph } from "./components/DependencyGraph";
import { DEFAULT_CBOM } from "./defaultCbom";
import type {
  CycloneDXCBOM,
  LayerType,
  NormalizedFinding,
  SeverityType,
} from "./types";

function getProp(
  props: Array<{ name: string; value: string }> | undefined,
  key: string,
  fallback = ""
): string {
  return props?.find((p) => p.name === key)?.value ?? fallback;
}

function shortenLocation(loc: string): string {
  if (loc.includes("->")) return loc;
  const parts = loc.replace(/\\/g, "/").split("/");
  return parts[parts.length - 1] || loc;
}

function normalizeCbom(cbom: CycloneDXCBOM): NormalizedFinding[] {
  return (cbom.components || []).map((comp) => {
    const props = comp.properties;
    const occ = comp.evidence?.occurrences?.[0];
    const location = occ?.location ?? "unknown";
    return {
      id: comp["bom-ref"],
      algorithm: comp.name,
      version: comp.version || "static",
      layer: (getProp(props, "cryptobom:layer", "AST") as LayerType) || "AST",
      severity:
        (getProp(props, "cryptobom:severity", "MEDIUM") as SeverityType) ||
        "MEDIUM",
      location,
      shortLocation: shortenLocation(location),
      line: occ?.line ?? 0,
      evidence: occ?.additionalContext ?? "",
      quantumVulnerable:
        getProp(props, "cryptobom:quantum_vulnerable", "false") === "true",
      hndlScore: parseFloat(getProp(props, "cryptobom:hndl_risk_score", "0")),
      remediation: getProp(props, "cryptobom:remediation", ""),
    };
  });
}

const SEVERITY_BADGE: Record<SeverityType, string> = {
  CRITICAL: "border-red-500/40 bg-red-500/10 text-red-400",
  HIGH: "border-orange-500/40 bg-orange-500/10 text-orange-400",
  MEDIUM: "border-[#D4AF37]/40 bg-[#D4AF37]/10 text-[#D4AF37]",
  LOW: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
};

const LAYER_ICON: Record<LayerType, React.ReactNode> = {
  AST: <FileCode2 className="h-3.5 w-3.5 text-[#D4AF37]" />,
  BINARY: <Cpu className="h-3.5 w-3.5 text-sky-400" />,
  NETWORK_TLS: <Network className="h-3.5 w-3.5 text-purple-400" />,
};

export function App() {
  const [cbom, setCbom] = useState<CycloneDXCBOM>(DEFAULT_CBOM);
  const [sourceLabel, setSourceLabel] = useState<string>("Built-in CBOM Artifact");
  const [uploadError, setUploadError] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [layerFilter, setLayerFilter] = useState<"ALL" | LayerType>("ALL");
  const [severityFilter, setSeverityFilter] = useState<"ALL" | SeverityType>("ALL");
  const [quantumOnly, setQuantumOnly] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const findings = useMemo(() => normalizeCbom(cbom), [cbom]);

  const kpis = useMemo(() => {
    const metaProps = cbom.metadata?.properties;
    const readiness = Number(
      getProp(metaProps, "cryptobom:quantum_readiness_score", "0")
    );
    const totalAssets = findings.length;
    const quantumVulnerable = findings.filter((f) => f.quantumVulnerable).length;
    const criticalRisk = findings.filter((f) => f.severity === "CRITICAL").length;
    return { readiness, totalAssets, quantumVulnerable, criticalRisk };
  }, [cbom, findings]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (layerFilter !== "ALL" && f.layer !== layerFilter) return false;
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (quantumOnly && !f.quantumVulnerable) return false;
      if (!q) return true;
      return (
        f.algorithm.toLowerCase().includes(q) ||
        f.location.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        f.remediation.toLowerCase().includes(q)
      );
    });
  }, [findings, layerFilter, severityFilter, quantumOnly, searchQuery]);

  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as CycloneDXCBOM;
        if (parsed.bomFormat !== "CycloneDX" || !Array.isArray(parsed.components)) {
          throw new Error("Invalid CycloneDX 1.6 CBOM structure.");
        }
        setCbom(parsed);
        setSourceLabel(file.name);
        setUploadError(null);
      } catch (err) {
        setUploadError(
          err instanceof Error ? err.message : "Failed to parse CBOM JSON."
        );
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="min-h-screen bg-[#090909] text-zinc-100">
      {/* Header */}
      <header className="border-b border-[#262626] bg-[#0d0d0d]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#D4AF37]/40 bg-[#D4AF37]/10 text-[#D4AF37]">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-zinc-50">
                  CryptoBOM-Guard
                </h1>
                <span className="rounded border border-[#D4AF37]/40 bg-[#D4AF37]/10 px-2 py-0.5 text-[11px] font-medium text-[#D4AF37]">
                  CycloneDX {cbom.specVersion || "1.6"}
                </span>
              </div>
              <p className="text-xs text-zinc-400">
                Automated Cryptographic Inventory &amp; Post-Quantum Agility Engine &bull;{" "}
                <span className="text-zinc-300">{sourceLabel}</span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#D4AF37] bg-[#D4AF37]/15 px-3.5 py-2 text-xs font-semibold text-[#D4AF37] transition hover:bg-[#D4AF37]/25"
            >
              <Upload className="h-3.5 w-3.5" />
              Load cbom_cyclonedx.json
            </button>
            <button
              type="button"
              onClick={() => {
                setCbom(DEFAULT_CBOM);
                setSourceLabel("Built-in CBOM Artifact");
                setUploadError(null);
              }}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#262626] bg-[#141414] px-3 py-2 text-xs font-medium text-zinc-300 transition hover:border-zinc-600 hover:text-white"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {uploadError && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
            {uploadError}
          </div>
        )}

        {/* KPI Cards */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[#262626] bg-[#141414] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Quantum Readiness
              </span>
              <Atom className="h-4 w-4 text-[#D4AF37]" />
            </div>
            <div className="mt-3 flex items-baseline gap-1.5">
              <span className="text-3xl font-bold text-[#D4AF37]">
                {kpis.readiness}
              </span>
              <span className="text-sm text-zinc-500">/ 100</span>
            </div>
            <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[#262626]">
              <div
                className="h-full rounded-full bg-[#D4AF37] transition-all"
                style={{ width: `${Math.min(100, Math.max(0, kpis.readiness))}%` }}
              />
            </div>
          </div>

          <div className="rounded-xl border border-[#262626] bg-[#141414] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Total Crypto Assets
              </span>
              <Layers className="h-4 w-4 text-zinc-400" />
            </div>
            <div className="mt-3 text-3xl font-bold text-zinc-100">
              {kpis.totalAssets}
            </div>
            <p className="mt-2 text-xs text-zinc-500">
              Across AST, Binary &amp; Network TLS
            </p>
          </div>

          <div className="rounded-xl border border-[#262626] bg-[#141414] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Quantum-Vulnerable
              </span>
              <AlertTriangle className="h-4 w-4 text-orange-400" />
            </div>
            <div className="mt-3 text-3xl font-bold text-orange-400">
              {kpis.quantumVulnerable}
            </div>
            <p className="mt-2 text-xs text-zinc-500">
              Susceptible to Shor&apos;s algorithm / HNDL
            </p>
          </div>

          <div className="rounded-xl border border-[#262626] bg-[#141414] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Critical Risk Count
              </span>
              <ShieldAlert className="h-4 w-4 text-red-400" />
            </div>
            <div className="mt-3 text-3xl font-bold text-red-400">
              {kpis.criticalRisk}
            </div>
            <p className="mt-2 text-xs text-zinc-500">
              Immediate remediation required
            </p>
          </div>
        </section>

        {/* Dependency Graph */}
        <DependencyGraph
          findings={findings}
          onSelectAlgorithm={(alg) => setSearchQuery(alg)}
        />

        {/* Filterable Findings Table */}
        <section className="rounded-xl border border-[#262626] bg-[#141414] p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                Cryptographic Findings Inventory
              </h2>
              <p className="text-xs text-zinc-400">
                Showing {filteredFindings.length} of {findings.length} discovered
                cryptographic assets
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search algorithm, file..."
                  className="rounded-lg border border-[#262626] bg-[#090909] py-1.5 pl-8 pr-3 text-xs text-zinc-200 placeholder-zinc-500 focus:border-[#D4AF37] focus:outline-none"
                />
              </div>

              <select
                value={layerFilter}
                onChange={(e) => setLayerFilter(e.target.value as "ALL" | LayerType)}
                className="rounded-lg border border-[#262626] bg-[#090909] px-2.5 py-1.5 text-xs text-zinc-200 focus:border-[#D4AF37] focus:outline-none"
              >
                <option value="ALL">All Layers</option>
                <option value="AST">AST</option>
                <option value="BINARY">BINARY</option>
                <option value="NETWORK_TLS">NETWORK_TLS</option>
              </select>

              <select
                value={severityFilter}
                onChange={(e) =>
                  setSeverityFilter(e.target.value as "ALL" | SeverityType)
                }
                className="rounded-lg border border-[#262626] bg-[#090909] px-2.5 py-1.5 text-xs text-zinc-200 focus:border-[#D4AF37] focus:outline-none"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>

              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#262626] bg-[#090909] px-2.5 py-1.5 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={quantumOnly}
                  onChange={(e) => setQuantumOnly(e.target.checked)}
                  className="accent-[#D4AF37]"
                />
                Quantum-Vulnerable Only
              </label>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#262626] text-[11px] uppercase tracking-wider text-zinc-400">
                  <th className="py-3 pr-4">Risk</th>
                  <th className="py-3 pr-4">Algorithm / Suite</th>
                  <th className="py-3 pr-4">Layer</th>
                  <th className="py-3 pr-4">Location</th>
                  <th className="py-3 pr-4">Quantum Vuln</th>
                  <th className="py-3 pr-4">HNDL Score</th>
                  <th className="py-3">Remediation Advice</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#262626]">
                {filteredFindings.map((f) => (
                  <tr key={f.id} className="hover:bg-white/[0.02]">
                    <td className="py-3 pr-4 align-top">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-[10px] font-semibold ${SEVERITY_BADGE[f.severity]}`}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="py-3 pr-4 align-top font-mono font-semibold text-zinc-100">
                      {f.algorithm}
                      {f.version !== "static" && (
                        <div className="mt-0.5 text-[10px] font-normal text-zinc-500">
                          {f.version}
                        </div>
                      )}
                    </td>
                    <td className="py-3 pr-4 align-top">
                      <span className="inline-flex items-center gap-1.5 rounded border border-[#262626] bg-[#090909] px-2 py-0.5 text-[11px] text-zinc-300">
                        {LAYER_ICON[f.layer]}
                        {f.layer}
                      </span>
                    </td>
                    <td className="py-3 pr-4 align-top font-mono text-zinc-300">
                      <div>
                        {f.shortLocation}
                        {f.line > 0 ? `:${f.line}` : ""}
                      </div>
                      {f.evidence && (
                        <div className="mt-1 max-w-xs truncate text-[10px] text-zinc-500">
                          {f.evidence}
                        </div>
                      )}
                    </td>
                    <td className="py-3 pr-4 align-top">
                      {f.quantumVulnerable ? (
                        <span className="inline-flex items-center gap-1 text-orange-400">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          Yes
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          No
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-4 align-top font-mono font-semibold text-[#D4AF37]">
                      {f.hndlScore.toFixed(1)} / 10
                    </td>
                    <td className="py-3 align-top text-zinc-300">
                      {f.remediation}
                    </td>
                  </tr>
                ))}
                {filteredFindings.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-zinc-500">
                      No findings match the current filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}

export default App;

