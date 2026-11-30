import { useEffect, useRef, useState } from 'react'
import { Html5Qrcode } from 'html5-qrcode'

type AnalysisResult = {
  scan_id: string
  created_at: string
  scan_status: string
  payload: string | null
  payload_type: string
  risk_level: string
  risk_score: number
  explanation: string
  url?: { hostname: string; registrable_domain: string; scheme: string } | null
  domain?: string | null
  indicators?: string[]
  domain_intelligence?: { status: string; message: string }
  model?: { probability: number | null; label: string; model_type: string; dataset_status: string }
  qr_image?: { found: boolean; count: number; error?: string; image_quality?: { mean_luminance: number; laplacian_variance: number } }
  multiple?: string[]
}

type HistoryItem = {
  id: string
  created_at: string
  payload_type: string
  domain: string | null
  risk_level: string
  risk_score: number
  scan_status: string
}

const API = import.meta.env.VITE_API_URL || `${window.location.protocol}//${window.location.hostname || 'localhost'}:8000/api`

async function fetchApi(input: RequestInfo | URL, init?: RequestInit) {
  try {
    return await fetch(input, init)
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error(`Cannot reach GhostLink's analysis service at ${API}. Start the backend and reload this page.`)
    }
    throw error
  }
}

function App() {
  const [page, setPage] = useState<'scanner' | 'history' | 'about'>('scanner')
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [dragging, setDragging] = useState(false)
  const [cameraActive, setCameraActive] = useState(false)
  const [cameraError, setCameraError] = useState('')
  const [retainHistory, setRetainHistory] = useState(true)
  const scannerRef = useRef<Html5Qrcode | null>(null)

  useEffect(() => () => {
    if (scannerRef.current) scannerRef.current.stop().catch(() => undefined)
  }, [])

  async function analyzePayload(payload: string) {
    setLoading(true)
    setError('')
    try {
      const response = await fetchApi(`${API}/scan/payload`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload, retain_history: retainHistory }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Analysis failed.')
      setResult(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed.')
    } finally {
      setLoading(false)
    }
  }

  async function analyzeFile(file: File) {
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setError('Unsupported format. Use PNG, JPG, JPEG, or WEBP.')
      return
    }
    if (file.size > 10 * 1024 * 1024) {
      setError('The image exceeds the 10 MB limit.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const form = new FormData()
      form.append('file', file)
      const response = await fetchApi(`${API}/scan/image?retain_history=${retainHistory}`, { method: 'POST', body: form })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Image analysis failed.')
      setResult(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Image analysis failed.')
    } finally {
      setLoading(false)
    }
  }

  function onPaste(event: React.ClipboardEvent) {
    const item = Array.from(event.clipboardData.items).find((entry) => entry.type.startsWith('image/'))
    if (item) {
      const file = item.getAsFile()
      if (file) analyzeFile(file)
    }
  }

  async function startCamera() {
    setCameraError('')
    setCameraActive(true)
    try {
      scannerRef.current = new Html5Qrcode('camera-view')
      await scannerRef.current.start(
        { facingMode: 'environment' },
        { fps: 8, qrbox: { width: 250, height: 250 } },
        async (decodedText) => {
          await scannerRef.current?.stop().catch(() => undefined)
          setCameraActive(false)
          await analyzePayload(decodedText)
        },
        () => undefined,
      )
    } catch {
      setCameraActive(false)
      setCameraError('Camera permission was denied or no camera is available.')
    }
  }

  async function stopCamera() {
    await scannerRef.current?.stop().catch(() => undefined)
    scannerRef.current = null
    setCameraActive(false)
  }

  function clearScan() {
    setResult(null)
    setError('')
  }

  return (
    <div className="app-shell" onPaste={onPaste}>
      <header className="topbar">
        <button className="brand" onClick={() => setPage('scanner')}>GhostLink AI</button>
        <nav aria-label="Primary navigation">
          <button className={page === 'scanner' ? 'nav-active' : ''} onClick={() => setPage('scanner')}>Scanner</button>
          <button className={page === 'history' ? 'nav-active' : ''} onClick={() => setPage('history')}>Scan History</button>
          <button className={page === 'about' ? 'nav-active' : ''} onClick={() => setPage('about')}>About</button>
        </nav>
      </header>

      {page === 'scanner' && (
        <main className="scanner-page">
          <section className="hero">
            <p className="eyebrow">AI QR SECURITY SCANNER</p>
            <h1>Inspect any QR code before opening it.</h1>
            <p className="hero-copy">Analyze QR codes, hidden URLs, domain characteristics and suspicious patterns to help identify phishing and malicious destinations.</p>
          </section>

          {!result && (
            <section className="scan-layout">
              <div
                className={`upload-zone ${dragging ? 'dragging' : ''}`}
                onDragEnter={(event) => { event.preventDefault(); setDragging(true) }}
                onDragOver={(event) => event.preventDefault()}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                  event.preventDefault()
                  setDragging(false)
                  const file = event.dataTransfer.files[0]
                  if (file) analyzeFile(file)
                }}
              >
                {cameraActive ? (
                  <div>
                    <div id="camera-view" className="camera-view" />
                    <button className="secondary-button camera-stop" onClick={stopCamera}>Stop camera</button>
                  </div>
                ) : (
                  <>
                    <div className="scan-mark" aria-hidden="true"><span /><span /><span /><span /></div>
                    <h2>Upload QR image</h2>
                    <p>Drag and drop here, or choose an image</p>
                    <label className="primary-button file-button">
                      Choose image
                      <input type="file" accept="image/png,image/jpeg,image/webp" onChange={(event) => {
                        const file = event.target.files?.[0]
                        if (file) analyzeFile(file)
                      }} />
                    </label>
                  </>
                )}
              </div>

              <aside className="scan-options">
                <h2>Other ways to scan</h2>
                <button className="option-button" onClick={startCamera} disabled={cameraActive}>Scan using camera</button>
                <p className="hint">Paste an image anywhere on this page with Ctrl+V or paste.</p>
                <label className="history-toggle">
                  <input type="checkbox" checked={retainHistory} onChange={(event) => setRetainHistory(event.target.checked)} />
                  Retain completed scans locally
                </label>
                {cameraError && <p className="error-text">{cameraError}</p>}
                {error && <p className="error-text">{error}</p>}
                {loading && <p className="progress-text">Detecting and analyzing QR payload…</p>}
              </aside>
            </section>
          )}

          {result && <ResultView result={result} onClear={clearScan} onAnalyzePayload={analyzePayload} />}
        </main>
      )}

      {page === 'history' && <HistoryPage />}
      {page === 'about' && <AboutPage />}
    </div>
  )
}

function ResultView({ result, onClear, onAnalyzePayload }: {
  result: AnalysisResult
  onClear: () => void
  onAnalyzePayload: (payload: string) => void
}) {
  const [confirmOpen, setConfirmOpen] = useState(false)
  const riskClass = result.risk_level.toLowerCase().replaceAll(' ', '-')

  async function copyPayload() {
    if (result.payload) await navigator.clipboard.writeText(result.payload)
  }

  function continueToDestination() {
    if (!result.payload || !/^https?:\/\//i.test(result.payload)) return
    if (result.risk_level === 'CAUTION' && !confirmOpen) {
      setConfirmOpen(true)
      return
    }
    window.open(result.payload, '_blank', 'noopener,noreferrer')
  }

  return (
    <section className="result-panel">
      <div className={`result-header ${riskClass}`}>
        <div>
          <p className="status-label">SCAN COMPLETED</p>
          <h2>{result.risk_level}</h2>
          <p>{result.explanation}</p>
        </div>
        <div className="score"><strong>{result.risk_score}</strong><span>/100</span><p>Risk score</p></div>
      </div>

      {result.scan_status === 'decode_failed' ? (
        <div className="destination-block">
          <h3>QR decoding failed</h3>
          <p>{result.explanation}</p>
          {result.qr_image?.image_quality && <p className="muted">Image quality: luminance {result.qr_image.image_quality.mean_luminance}, detail variance {result.qr_image.image_quality.laplacian_variance}</p>}
          <button className="primary-button" onClick={onClear}>Try another image</button>
        </div>
      ) : (
        <>
          <div className="destination-block">
            <div className="section-heading"><h3>Destination</h3><span>{result.payload_type}</span></div>
            <code>{result.payload || 'Not available'}</code>
            {result.url && <div className="domain-line"><span>Actual domain</span><strong>{result.url.registrable_domain}</strong></div>}
          </div>

          <div className="analysis-grid">
            <details open>
              <summary>QR and URL analysis</summary>
              <p><strong>QR detection:</strong> {result.qr_image ? 'Image supplied' : 'Payload supplied directly'}</p>
              {result.url && <><p><strong>Hostname:</strong> {result.url.hostname}</p><p><strong>HTTPS:</strong> {result.url.scheme === 'https' ? 'Yes' : 'No'}</p></>}
            </details>
            <details open>
              <summary>Security findings</summary>
              {result.indicators?.length ? <ul>{result.indicators.map((item) => <li key={item}>{item}</li>)}</ul> : <p>No strong indicators were identified.</p>}
            </details>
            <details><summary>Domain intelligence</summary><p>{result.domain_intelligence?.message || 'Domain intelligence unavailable.'}</p></details>
            <details>
              <summary>AI analysis</summary>
              <p>Model: {result.model?.model_type || 'Unavailable'}</p>
              <p>Model probability: {result.model?.probability == null ? 'Not applicable' : result.model.probability}</p>
              <p>Dataset status: {result.model?.dataset_status || 'Unknown'}</p>
            </details>
          </div>

          {result.multiple && result.multiple.length > 1 && (
            <div className="multiple-codes">
              <p>{result.multiple.length} QR codes were found.</p>
              {result.multiple.map((payload) => <button key={payload} onClick={() => onAnalyzePayload(payload)}>{payload.slice(0, 80)}</button>)}
            </div>
          )}

          <div className="result-actions">
            {result.risk_level !== 'HIGH RISK' && (
              <>
                {confirmOpen && <button className="danger-button" onClick={continueToDestination}>Confirm and continue</button>}
                {!confirmOpen && <button className="primary-button" onClick={continueToDestination}>Continue to destination</button>}
              </>
            )}
            {result.payload && <button className="secondary-button" onClick={copyPayload}>Copy URL</button>}
            <button className="text-button" onClick={onClear}>Close result</button>
          </div>
        </>
      )}
    </section>
  )
}

function HistoryPage() {
  const [items, setItems] = useState<HistoryItem[]>([])
  const [search, setSearch] = useState('')
  const [risk, setRisk] = useState('')

  async function load() {
    const params = new URLSearchParams({ search, risk })
    const response = await fetchApi(`${API}/history?${params}`)
    if (response.ok) setItems((await response.json()).items)
  }

  useEffect(() => { void load() }, [search, risk])

  async function removeAll() {
    await fetchApi(`${API}/history`, { method: 'DELETE' })
    void load()
  }

  async function removeOne(id: string) {
    await fetchApi(`${API}/history/${id}`, { method: 'DELETE' })
    void load()
  }

  return (
    <main className="content-page">
      <div className="page-heading"><div><p className="eyebrow">LOCAL RECORDS</p><h1>Scan history</h1></div><button className="secondary-button" onClick={removeAll}>Clear history</button></div>
      <div className="history-controls">
        <input placeholder="Search domain or payload type" value={search} onChange={(event) => setSearch(event.target.value)} />
        <select value={risk} onChange={(event) => setRisk(event.target.value)} aria-label="Filter by risk">
          <option value="">All risk levels</option><option>LOW RISK</option><option>CAUTION</option><option>HIGH RISK</option><option>UNABLE TO VERIFY</option>
        </select>
      </div>
      {items.length === 0 ? <div className="empty-state"><h2>No scans recorded</h2><p>Completed scans appear here only when local history is enabled.</p></div> : (
        <div className="history-table">
          {items.map((item) => (
            <article key={item.id}>
              <div><strong>{item.domain || item.payload_type}</strong><p>{new Date(item.created_at).toLocaleString()}</p></div>
              <span className={`risk-chip ${item.risk_level.toLowerCase().replaceAll(' ', '-')}`}>{item.risk_level}</span>
              <b>{item.risk_score}/100</b>
              <button className="text-button" onClick={() => removeOne(item.id)}>Delete</button>
            </article>
          ))}
        </div>
      )}
    </main>
  )
}

function AboutPage() {
  return (
    <main className="content-page about-page">
      <p className="eyebrow">ABOUT</p><h1>See what is hiding behind the code.</h1>
      <p>GhostLink AI combines QR decoding, URL feature analysis, deterministic security rules, and a local machine-learning model to assess suspicious destinations.</p>
      <div className="about-grid">
        <section><h2>Privacy</h2><p>Image files are processed by the local backend. No image is retained automatically. Scan history is optional and can be cleared at any time.</p></section>
        <section><h2>Limitations</h2><p>No security scanner can guarantee that a destination is safe. External domain and reputation intelligence may be unavailable.</p></section>
      </div>
    </main>
  )
}

export default App
