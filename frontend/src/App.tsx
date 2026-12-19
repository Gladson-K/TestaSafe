import { useMemo, useState } from 'react'

const SAMPLE = `# Example firewall rule export (generic text format) - read-only lint, no network access
10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde   # app servers to payment API
20 allow tcp any any 22 untrusted->trusted            # intentionally bad: broad SSH access
30 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde   # shadowed by rule 10
40 deny any any any any any->any
`

type Finding = { rule_seq: number; check: string; severity: string; message: string; compliance_clauses?: string[] }
type Scenario = { name: string; kill_chain_stage: string; detected: boolean; compliance_tags: string[] }
type Report = {
  verdict: 'PASS' | 'FAIL'
  authorization_and_scope: Record<string, string>
  scenario_results: Scenario[]
  firewall_findings: Finding[]
  summary: { scenarios_run: number; scenarios_undetected: number; firewall_findings_total: number; firewall_findings_high_severity: number }
  manifest: { tool_version: string; timestamp_utc: string; config_sha256: string }
}

export function App() {
  const [rules, setRules] = useState(SAMPLE)
  const [cdeZone, setCdeZone] = useState('cde')
  const [authorizedBy, setAuthorizedBy] = useState('UNFILLED — name/title of authorizer')
  const [environment, setEnvironment] = useState('bundled mock target (no production systems)')
  const [dateRange, setDateRange] = useState(new Date().toISOString().slice(0, 10))
  const [notes, setNotes] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const apiBase = useMemo(() => (import.meta as any).env?.VITE_API_BASE || '', [])

  async function runAssess() {
    setBusy(true); setErr('')
    try {
      const r = await fetch(`${apiBase}/api/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rules_text: rules, cde_zone: cdeZone, authorized_by: authorizedBy, environment, date_range: dateRange, notes })
      })
      const data = await r.json()
      if (!r.ok) throw new Error(data.detail || JSON.stringify(data))
      setReport(data)
    } catch (e: any) { setErr(e.message || String(e)); setReport(null) }
    finally { setBusy(false) }
  }

  function loadGood() {
    setRules(`10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde\n20 deny any any any any any->any\n`)
  }

  function downloadJson() {
    if (!report) return
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'sentinelvault-report.json'; a.click()
  }

  return (
    <div className="wrap">
      <header>
        <div>
          <h1>Sentinel<span>Vault</span></h1>
          <p className="sub">Safe, simulation-based security validation & firewall-policy assurance for financial services. Runs only against a bundled synthetic target and rule text you supply. No exploits, no scanning, no connections to live/third-party systems.</p>
        </div>
        <div className="badge">Tier B · defensive evidence tool</div>
      </header>

      <div className="grid">
        <div className="panel">
          <h2>1) Scope & authorization (required for real use)</h2>
          <div className="row">
            <div><label>Authorized by (name/title)</label><input value={authorizedBy} onChange={e => setAuthorizedBy(e.target.value)} /></div>
            <div><label>Environment</label><input value={environment} onChange={e => setEnvironment(e.target.value)} /></div>
          </div>
          <div className="row">
            <div><label>Date / range</label><input value={dateRange} onChange={e => setDateRange(e.target.value)} /></div>
            <div><label>CDE zone name (for exposure check)</label><input value={cdeZone} onChange={e => setCdeZone(e.target.value)} /></div>
          </div>
          <label>Notes (optional)</label>
          <input value={notes} onChange={e => setNotes(e.target.value)} placeholder="Ticket/scope reference" />

          <h2 style={{ marginTop: 16 }}>2) Firewall rule export (text)</h2>
          <textarea value={rules} onChange={e => setRules(e.target.value)} spellCheck={false} />
          <div className="actions">
            <button onClick={runAssess} disabled={busy}>{busy ? 'Running…' : 'Run assessment'}</button>
            <button className="ghost" onClick={loadGood} disabled={busy}>Load clean sample</button>
            <span className="note">Deterministic checks. Synthetic data only.</span>
          </div>
          {err && <div className="err">Error: {err}</div>}
        </div>

        <div className="panel">
          <h2>3) Result</h2>
          {!report && <p className="note">Run an assessment to see scenario detection, firewall findings, and compliance mapping (PCI-DSS, DORA, NIST CSF, ISO 27001, CERT-In, RBI/SEBI, DPDP, etc.).</p>}
          {report && (
            <>
              <div className={`verdict ${report.verdict === 'PASS' ? 'pass' : 'fail'}`}>{report.verdict === 'PASS' ? 'PASS' : 'FAIL'}</div>
              <div className="note">Manifest: v{report.manifest.tool_version} · {report.manifest.timestamp_utc} · cfg {report.manifest.config_sha256.slice(0, 12)}…</div>
              <div className="kpis">
                <div className="kpi"><div className="n">{report.summary.scenarios_run}</div><div className="l">Scenarios run</div></div>
                <div className="kpi"><div className="n" style={{color: report.summary.scenarios_undetected? 'var(--bad)':'var(--accent)'}}>{report.summary.scenarios_undetected}</div><div className="l">Undetected</div></div>
                <div className="kpi"><div className="n">{report.summary.firewall_findings_total}</div><div className="l">Firewall findings</div></div>
                <div className="kpi"><div className="n" style={{color: report.summary.firewall_findings_high_severity? 'var(--bad)':'var(--accent)'}}>{report.summary.firewall_findings_high_severity}</div><div className="l">High severity</div></div>
              </div>
              <div className="actions"><button className="ghost" onClick={downloadJson}>Download JSON report</button></div>
            </>
          )}
        </div>
      </div>

      {report && (
        <div className="grid" style={{ marginTop: 16 }}>
          <div className="panel">
            <h2>Scenario detection (synthetic target)</h2>
            <table>
              <thead><tr><th>Scenario</th><th>Stage</th><th>Detected</th><th>Tags</th></tr></thead>
              <tbody>
                {report.scenario_results.map((s, i) => (
                  <tr key={i}>
                    <td>{s.name}</td><td>{s.kill_chain_stage}</td>
                    <td><span className={`pill ${s.detected ? 'ok' : 'badpill'}`}>{s.detected ? 'DETECTED' : 'UNDETECTED'}</span></td>
                    <td className="note">{s.compliance_tags.join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="panel">
            <h2>Firewall findings (static lint)</h2>
            <table>
              <thead><tr><th>#</th><th>Severity</th><th>Check</th><th>Message</th></tr></thead>
              <tbody>
                {report.firewall_findings.map((f, i) => (
                  <tr key={i}>
                    <td>{f.rule_seq}</td>
                    <td><span className={`pill ${f.severity === 'high' ? 'badpill' : f.severity === 'medium' ? 'warn' : 'ok'}`}>{f.severity}</span></td>
                    <td>{f.check}<div className="note">{(f.compliance_clauses||[]).slice(0,2).join(' · ')}</div></td>
                    <td>{f.message}</td>
                  </tr>
                ))}
                {report.firewall_findings.length === 0 && <tr><td colSpan={4} className="note">No findings.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <footer>Evidence support only — not certification/legal advice. Use synthetic data; do not paste secrets or customer PII. Authorized testing only.</footer>
    </div>
  )
}
