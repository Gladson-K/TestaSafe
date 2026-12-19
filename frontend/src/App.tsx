import { useEffect, useMemo, useState } from 'react'

const SAMPLE = `# Example firewall rule export (generic text format) - read-only lint, no network access
10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde   # app servers to payment API
20 allow tcp any any 22 untrusted->trusted            # intentionally bad: broad SSH access
30 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde   # shadowed by rule 10
40 deny any any any any any->any
`
type Finding = { rule_seq: number; check: string; severity: string; message: string; compliance_clauses?: string[] }
type Scenario = { id:string; name: string; description:string; kill_chain_stage: string; detected?: boolean; compliance_tags: string[] }
type Report = {
  verdict: 'PASS' | 'FAIL'; run_id?: number; app_version?: string;
  authorization_and_scope: Record<string, string>
  scenario_results: Scenario[]
  firewall_findings: Finding[]
  summary: { scenarios_run: number; scenarios_undetected: number; firewall_findings_total: number; firewall_findings_high_severity: number }
  manifest: { tool_version: string; timestamp_utc: string; config_sha256: string }
}
type RunRow = { id:number; verdict:string; summary:Report['summary']; manifest:Report['manifest']; scope:Record<string,string> }

const tabs = ['Assess','Lint','Scenarios','History','Audit','About'] as const
type Tab = typeof tabs[number]

export function App() {
  const [tab, setTab] = useState<Tab>('Assess')
  const [rules, setRules] = useState(SAMPLE)
  const [cdeZone, setCdeZone] = useState('cde')
  const [authorizedBy, setAuthorizedBy] = useState('UNFILLED — name/title of authorizer')
  const [environment, setEnvironment] = useState('bundled mock target (no production systems)')
  const [dateRange, setDateRange] = useState(new Date().toISOString().slice(0, 10))
  const [notes, setNotes] = useState('')
  const [profile, setProfile] = useState('all')
  const [report, setReport] = useState<Report | null>(null)
  const [lintRes, setLintRes] = useState<any>(null)
  const [scenarios, setScenarios] = useState<Scenario[]>([])
  const [runs, setRuns] = useState<RunRow[]>([])
  const [meta, setMeta] = useState<any>(null)
  const [apiKey, setApiKey] = useState('')
  const [auditRows, setAuditRows] = useState<any[]>([])
  const [selectedRun, setSelectedRun] = useState<any>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const apiBase = useMemo(() => (import.meta as any).env?.VITE_API_BASE || '', [])

  async function api(path:string, init?:RequestInit) {
    const headers:any = {'Content-Type':'application/json', ...(init?.headers||{})}
    if (apiKey) headers['X-API-Key'] = apiKey
    const r = await fetch(`${apiBase}${path}`, { ...init, headers })
    const data = await r.json().catch(()=> ({}))
    if (!r.ok) throw new Error(data.detail || JSON.stringify(data))
    return data
  }
  async function loadMeta() { try { setMeta(await api('/api/meta')); setScenarios(await api('/api/scenarios')); } catch(e:any){ /* backend may be starting */ } }
  async function loadRuns() { try { setRuns(await api('/api/runs')) } catch {} }
  async function loadAudit() { try { setAuditRows(await api('/api/audit')) } catch {} }
  async function openRun(id:number){ try { setSelectedRun(await api(`/api/runs/${id}`)); setTab('History') } catch(e:any){ setErr(e.message) } }
  useEffect(() => { loadMeta(); loadRuns(); loadAudit() }, [])

  async function runAssess() {
    setBusy(true); setErr('')
    try {
      const data = await api('/api/assess', { method:'POST', body: JSON.stringify({ rules_text: rules, cde_zone: cdeZone, authorized_by: authorizedBy, environment, date_range: dateRange, notes, profile }) })
      setReport(data); loadRuns(); loadAudit(); setTab('Assess')
    } catch (e:any) { setErr(e.message || String(e)) } finally { setBusy(false) }
  }
  async function runLint() {
    setBusy(true); setErr('')
    try { setLintRes(await api('/api/lint', { method:'POST', body: JSON.stringify({ rules_text: rules, cde_zone: cdeZone }) })); setTab('Lint') }
    catch(e:any){ setErr(e.message||String(e)) } finally { setBusy(false) }
  }
  function loadGood(){ setRules(`10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde\n20 deny any any any any any->any\n`) }
  function downloadJson(obj:any, name:string){ const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'})); a.download=name; a.click() }

  return (
    <div className="wrap">
      <header>
        <div>
          <h1>Sentinel<span>Vault</span></h1>
          <p className="sub">Safe, simulation-based security validation & firewall-policy assurance for financial services. Runs only against a bundled synthetic target and rule text you supply. No exploits, no scanning, no connections to live/third-party systems.</p>
        </div>
        <div className="badge">v{meta?.version || '0.4.0'} · Tier B · defensive</div>
      </header>

      <div className="tabs">
        {tabs.map(t => <button key={t} className={`tab ${tab===t?'active':''}`} onClick={()=>setTab(t)}>{t}</button>)}
      </div>

      <div className="grid">
        <div className="panel">
          <h2>Scope & authorization (required for real use)</h2>
          <div className="row">
            <div><label>Authorized by (name/title)</label><input value={authorizedBy} onChange={e=>setAuthorizedBy(e.target.value)} /></div>
            <div><label>Environment</label><input value={environment} onChange={e=>setEnvironment(e.target.value)} /></div>
          </div>
          <div className="row">
            <div><label>Date / range</label><input value={dateRange} onChange={e=>setDateRange(e.target.value)} /></div>
            <div><label>CDE zone name</label><input value={cdeZone} onChange={e=>setCdeZone(e.target.value)} /></div>
          </div>
          <div className="row">
            <div><label>Compliance profile</label>
              <select value={profile} onChange={e=>setProfile(e.target.value)}>
                <option value="all">All (global + India)</option>
                <option value="india_fintech">India FinTech (CERT-In/RBI/SEBI/DPDP)</option>
                <option value="pci_dss">PCI DSS 4.0</option>
                <option value="dora_nist">DORA / NIST / ISO 27001</option>
              </select>
            </div>
            <div><label>Notes</label><input value={notes} onChange={e=>setNotes(e.target.value)} placeholder="Ticket/scope reference" /></div>
          </div>
          <div className="row">
            <div><label>API key (optional, if server requires)</label><input value={apiKey} onChange={e=>setApiKey(e.target.value)} placeholder="X-API-Key" /></div>
            <div><label>Backend</label><input value={apiBase || '(same origin / proxy)'} readOnly /></div>
          </div>
          <h2 style={{marginTop:16}}>Firewall rule export (text)</h2>
          <textarea value={rules} onChange={e=>setRules(e.target.value)} spellCheck={false} />
          <div className="actions">
            <button onClick={runAssess} disabled={busy}>{busy?'Running…':'Run full assessment'}</button>
            <button className="ghost" onClick={runLint} disabled={busy}>Lint rules only</button>
            <button className="ghost" onClick={loadGood} disabled={busy}>Load clean sample</button>
          </div>
          {err && <div className="err">Error: {err}</div>}
          <p className="note">Deterministic checks. Synthetic data only. Evidence support, not certification/legal advice.</p>
        </div>

        <div className="panel">
          {tab === 'Assess' && (<>
            <h2>Assessment result</h2>
            {!report && <p className="note">Run an assessment to see scenario detection, firewall findings, and compliance mapping.</p>}
            {report && <ResultSummary report={report} onDownload={()=>downloadJson(report,'sentinelvault-report.json')} />}
          </>)}
          {tab === 'Lint' && (<>
            <h2>Lint result (rules only)</h2>
            {!lintRes && <p className="note">Run "Lint rules only" to check rule quality without scenarios.</p>}
            {lintRes && (<>
              <div className="kpis">
                <div className="kpi"><div className="n">{lintRes.rules_count}</div><div className="l">Rules parsed</div></div>
                <div className="kpi"><div className="n" style={{color:lintRes.summary.high?'var(--bad)':'var(--accent)'}}>{lintRes.summary.high}</div><div className="l">High</div></div>
                <div className="kpi"><div className="n" style={{color:lintRes.summary.medium?'var(--warn)':'var(--accent)'}}>{lintRes.summary.medium}</div><div className="l">Medium</div></div>
                <div className="kpi"><div className="n">{lintRes.summary.low}</div><div className="l">Low</div></div>
              </div>
              <FindingsTable findings={lintRes.findings||[]} />
            </>)}
          </>)}
          {tab === 'Scenarios' && (<>
            <h2>Scenario library (synthetic, safe)</h2>
            <table><thead><tr><th>ID</th><th>Name</th><th>Stage</th><th>Tags</th></tr></thead>
              <tbody>{scenarios.map(s=>(<tr key={s.id}><td>{s.id}</td><td>{s.name}<div className="note">{s.description}</div></td><td>{s.kill_chain_stage}</td><td className="note">{s.compliance_tags.join(', ')}</td></tr>))}</tbody>
            </table>
          </>)}
          {tab === 'History' && (<>
            <h2>Run history (persisted)</h2>
            <div className="actions" style={{marginTop:0}}><button className="ghost" onClick={loadRuns}>Refresh</button></div>
            <table><thead><tr><th>ID</th><th>Verdict</th><th>Undetected</th><th>High FW</th><th>Profile</th><th>When</th><th></th></tr></thead>
              <tbody>{runs.map(r=>(<tr key={r.id}><td>#{r.id}</td><td><span className={`pill ${r.verdict==='PASS'?'ok':'badpill'}`}>{r.verdict}</span></td><td>{r.summary.scenarios_undetected}</td><td>{r.summary.firewall_findings_high_severity}</td><td className="note">{r.scope?.profile||'all'}</td><td className="note">{r.manifest?.timestamp_utc || r.ts}</td><td><button className="ghost" onClick={()=>openRun(r.id)}>View</button></td></tr>))}
              {runs.length===0 && <tr><td colSpan={7} className="note">No runs yet.</td></tr>}</tbody>
            </table>
            {selectedRun && <div style={{marginTop:12}}><h2>Run #{selectedRun.run_id} detail</h2><ResultSummary report={selectedRun} onDownload={()=>downloadJson(selectedRun,`sentinelvault-run-${selectedRun.run_id}.json`)} /></div>}
          </>)}
          {tab === 'Audit' && (<>
            <h2>Audit log (persisted)</h2>
            <div className="actions" style={{marginTop:0}}><button className="ghost" onClick={loadAudit}>Refresh</button></div>
            <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
              <tbody>{auditRows.map((a:any)=>(<tr key={a.id}><td className="note">{a.ts}</td><td>{a.actor}</td><td>{a.action}</td><td className="note">{JSON.stringify(a.detail)}</td></tr>))}
              {auditRows.length===0 && <tr><td colSpan={4} className="note">No audit entries.</td></tr>}</tbody>
            </table>
          </>)}
          {tab === 'About' && (<>
            <h2>About / safety</h2>
            <p className="note">SentinelVault is a defensive security-validation and firewall-policy-assurance tool. It runs deterministic scenarios against a bundled synthetic mock target and statically lints rule text you supply. It never performs real attacks, scanning, exploitation, or connections to third-party/live systems. Outputs are evidence-support only (not certification or legal advice). Use authorized synthetic/demo data only; never paste secrets/PII.</p>
            <p className="note">Framework mapping (starter): PCI-DSS 4.0, DORA, NIST CSF 2.0, ISO 27001, CERT-In Directions, RBI/SEBI, DPDP, GLBA/FFIEC, SOX. India-first, global-ready. Human review required before release.</p>
            <div className="note">API: {apiBase || '(same origin)'} · Core: {meta?.core_version || '0.1.0'} · App: {meta?.version || '0.10.0'} · Auth required: {String(meta?.auth?.api_key_required ?? false)}</div>
          </>)}
        </div>
      </div>

      {report && tab==='Assess' && (
        <div className="grid" style={{marginTop:16}}>
          <div className="panel">
            <h2>Scenario detection (synthetic target)</h2>
            <table><thead><tr><th>Scenario</th><th>Stage</th><th>Detected</th><th>Tags</th></tr></thead>
              <tbody>{report.scenario_results.map((s,i)=>(<tr key={i}><td>{s.name}</td><td>{s.kill_chain_stage}</td><td><span className={`pill ${s.detected?'ok':'badpill'}`}>{s.detected?'DETECTED':'UNDETECTED'}</span></td><td className="note">{s.compliance_tags.join(', ')}</td></tr>))}</tbody>
            </table>
          </div>
          <div className="panel">
            <h2>Firewall findings (static lint)</h2>
            <FindingsTable findings={report.firewall_findings} />
          </div>
        </div>
      )}

      <footer>Authorized testing only · synthetic data only · no secrets/PII · evidence support, not legal/certification advice.</footer>
    </div>
  )
}

function ResultSummary({report, onDownload}:{report:Report; onDownload:()=>void}) {
  async function downloadMd(){
    const r = await fetch(`${(import.meta as any).env?.VITE_API_BASE||''}/api/runs/${report.run_id}/report.md`)
    if(!r.ok) return onDownload()
    const d = await r.json(); const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([d.markdown],{type:'text/markdown'})); a.download=`sentinelvault-run-${report.run_id||'report'}.md`; a.click()
  }
  return (<>
    <div className={`verdict ${report.verdict==='PASS'?'pass':'fail'}`}>{report.verdict==='PASS'?'PASS':'FAIL'}</div>
    <div className="note">Run #{report.run_id ?? '-'} · v{report.manifest.tool_version} · {report.manifest.timestamp_utc} · cfg {report.manifest.config_sha256.slice(0,12)}…</div>
    <div className="kpis">
      <div className="kpi"><div className="n">{report.summary.scenarios_run}</div><div className="l">Scenarios run</div></div>
      <div className="kpi"><div className="n" style={{color:report.summary.scenarios_undetected?'var(--bad)':'var(--accent)'}}>{report.summary.scenarios_undetected}</div><div className="l">Undetected</div></div>
      <div className="kpi"><div className="n">{report.summary.firewall_findings_total}</div><div className="l">Firewall findings</div></div>
      <div className="kpi"><div className="n" style={{color:report.summary.firewall_findings_high_severity?'var(--bad)':'var(--accent)'}}>{report.summary.firewall_findings_high_severity}</div><div className="l">High severity</div></div>
    </div>
    <div className="actions"><button className="ghost" onClick={onDownload}>Download JSON</button>{report.run_id && <button className="ghost" onClick={downloadMd}>Download Markdown</button>}</div>
  </>)
}

function FindingsTable({findings}:{findings:Finding[]}) {
  return <table><thead><tr><th>#</th><th>Severity</th><th>Check</th><th>Message</th></tr></thead>
    <tbody>{findings.map((f,i)=>(<tr key={i}><td>{f.rule_seq}</td><td><span className={`pill ${f.severity==='high'?'badpill':f.severity==='medium'?'warn':'ok'}`}>{f.severity}</span></td><td>{f.check}<div className="note">{(f.compliance_clauses||[]).slice(0,2).join(' · ')}</div></td><td>{f.message}</td></tr>))}
    {findings.length===0 && <tr><td colSpan={4} className="note">No findings.</td></tr>}</tbody></table>
}
