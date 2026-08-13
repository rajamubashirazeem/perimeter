import React, { useState, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useAction, useQuery } from 'convex/react';
import { api } from '../convex/_generated/api';

const VERDICT_STYLES = {
  malicious: { label: 'MALICIOUS', text: 'text-threat', dot: 'bg-threat' },
  suspicious: { label: 'SUSPICIOUS', text: 'text-amber', dot: 'bg-amber' },
  harmless: { label: 'CLEAN', text: 'text-phosphor', dot: 'bg-phosphor' },
  undetected: { label: 'UNDETECTED', text: 'text-fog', dot: 'bg-fog' },
  timeout: { label: 'TIMEOUT', text: 'text-fog', dot: 'bg-fog' },
};

function verdictOf(scan) {
  if (scan.malicious > 0) return VERDICT_STYLES.malicious;
  if (scan.suspicious > 0) return VERDICT_STYLES.suspicious;
  return VERDICT_STYLES.harmless;
}

function RadarSweep() {
  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden rounded-2xl">
      <motion.div
        className="absolute left-0 right-0 h-px bg-gradient-to-r from-transparent via-phosphor/70 to-transparent"
        initial={{ top: '-5%' }}
        animate={{ top: '105%' }}
        transition={{ duration: 3.2, repeat: Infinity, ease: 'linear' }}
      />
    </div>
  );
}

function Gauge({ malicious, suspicious, total }) {
  const size = 176;
  const stroke = 10;
  const r = (size - stroke) / 2;
  const circumference = 2 * Math.PI * r;
  const badFraction = total > 0 ? (malicious + suspicious) / total : 0;
  const dash = circumference * badFraction;

  const status =
    total === 0
      ? { label: 'NO DATA', color: '#8fa3a3' }
      : malicious > 0
      ? { label: 'THREAT DETECTED', color: '#ff6b5e' }
      : suspicious > 0
      ? { label: 'FLAGGED', color: '#e8b95c' }
      : { label: 'CLEAN', color: '#5ce6a6' };

  return (
    <div className="relative flex h-44 w-44 items-center justify-center">
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#232c31" strokeWidth={stroke} fill="none" />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={status.color}
          strokeWidth={stroke}
          strokeLinecap="round"
          fill="none"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: circumference - dash }}
          transition={{ duration: 1.1, ease: 'easeOut' }}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="font-display text-3xl font-semibold text-mist">
          {malicious + suspicious}
          <span className="text-fog">/{total}</span>
        </span>
        <span className="mt-1 text-[10px] tracking-[0.2em] text-fog">{status.label}</span>
      </div>
    </div>
  );
}

function VendorRow({ name, category, result, index }) {
  const style = VERDICT_STYLES[category] || VERDICT_STYLES.undetected;
  return (
    <motion.div
      initial={{ opacity: 0, x: -8 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ delay: index * 0.02, duration: 0.25 }}
      className="flex items-center justify-between border-b border-line/60 px-4 py-2.5 text-sm"
    >
      <span className="text-mist">{name}</span>
      <span className={`flex items-center gap-2 text-xs tracking-wide ${style.text}`}>
        <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
        {result || style.label}
      </span>
    </motion.div>
  );
}

function RecentFeed() {
  const recent = useQuery(api.virustotal.recentScans);

  return (
    <div className="mt-8 rounded-2xl border border-line bg-panel/60 p-5">
      <div className="mb-3 flex items-center gap-2 text-[11px] tracking-[0.2em] text-fog">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-phosphor" />
        LIVE FEED &middot; ALL VISITORS
      </div>
      {recent === undefined ? (
        <p className="text-xs text-fog">Connecting…</p>
      ) : recent.length === 0 ? (
        <p className="text-xs text-fog">No scans yet. Be the first.</p>
      ) : (
        <div className="space-y-2">
          {recent.map((scan) => {
            const style = verdictOf(scan);
            return (
              <div key={scan._id} className="flex items-center justify-between text-xs">
                <span className="truncate pr-4 text-mist/80">{scan.target}</span>
                <span className={`flex shrink-0 items-center gap-1.5 ${style.text}`}>
                  <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
                  {style.label}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [mode, setMode] = useState('url'); // 'url' | 'hash'
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('idle'); // idle | scanning | done | error
  const [error, setErrorMsg] = useState('');
  const [report, setReport] = useState(null);
  const pollRef = useRef(null);

  const submitUrlScan = useAction(api.virustotal.submitUrlScan);
  const pollAnalysisAction = useAction(api.virustotal.pollAnalysis);
  const scanHashAction = useAction(api.virustotal.scanHash);

  useEffect(() => () => clearTimeout(pollRef.current), []);

  async function handleScan(e) {
    e.preventDefault();
    if (!query.trim()) return;
    setStatus('scanning');
    setErrorMsg('');
    setReport(null);

    try {
      if (mode === 'url') {
        const { analysisId } = await submitUrlScan({ url: query.trim() });
        pollAnalysis(analysisId, query.trim());
      } else {
        const data = await scanHashAction({ hash: query.trim() });
        setReport(data);
        setStatus('done');
      }
    } catch (err) {
      setErrorMsg(err.message || 'Something went wrong');
      setStatus('error');
    }
  }

  async function pollAnalysis(id, target, attempt = 0) {
    if (attempt > 15) {
      setErrorMsg('Analysis is taking longer than expected. Try again shortly.');
      setStatus('error');
      return;
    }
    try {
      const data = await pollAnalysisAction({ analysisId: id, target });
      if (data.status === 'completed') {
        setReport(data);
        setStatus('done');
      } else {
        pollRef.current = setTimeout(() => pollAnalysis(id, target, attempt + 1), 2000);
      }
    } catch (err) {
      setErrorMsg(err.message || 'Something went wrong');
      setStatus('error');
    }
  }

  return (
    <div className="min-h-screen bg-ink bg-grid bg-grid text-mist">
      <div className="mx-auto max-w-3xl px-6 py-16">
        {/* Header */}
        <motion.header
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="mb-12"
        >
          <div className="mb-3 flex items-center gap-2 text-[11px] tracking-[0.3em] text-phosphorDim">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-phosphor" />
            THREAT INTELLIGENCE &middot; ON DEMAND
          </div>
          <h1 className="font-display text-4xl font-semibold tracking-tight text-mist sm:text-5xl">
            PERIMETER
          </h1>
          <p className="mt-3 max-w-lg text-sm leading-relaxed text-fog">
            Submit a URL or a file hash. Perimeter checks it against dozens of security
            vendors and returns a verdict — no signup, no local install.
          </p>
        </motion.header>

        {/* Scan console */}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.1 }}
          className="relative overflow-hidden rounded-2xl border border-line bg-panel/80 p-6 shadow-[0_0_0_1px_rgba(92,230,166,0.05)]"
        >
          {status === 'scanning' && <RadarSweep />}

          <div className="mb-5 inline-flex rounded-lg border border-line bg-graphite p-1 text-xs">
            {['url', 'hash'].map((m) => (
              <button
                key={m}
                onClick={() => {
                  setMode(m);
                  setStatus('idle');
                  setReport(null);
                  setQuery('');
                }}
                className={`rounded-md px-3 py-1.5 tracking-wide transition-colors ${
                  mode === m ? 'bg-phosphorDim/20 text-phosphor' : 'text-fog hover:text-mist'
                }`}
              >
                {m === 'url' ? 'URL' : 'FILE HASH'}
              </button>
            ))}
          </div>

          <form onSubmit={handleScan} className="flex flex-col gap-3 sm:flex-row">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={mode === 'url' ? 'https://example.com/path' : 'SHA-256, SHA-1, or MD5'}
              className="flex-1 rounded-lg border border-line bg-graphite px-4 py-3 text-sm text-mist placeholder:text-fog/50 outline-none focus:border-phosphorDim focus:ring-1 focus:ring-phosphorDim"
              spellCheck={false}
            />
            <motion.button
              whileTap={{ scale: 0.97 }}
              type="submit"
              disabled={status === 'scanning'}
              className="rounded-lg bg-phosphor px-6 py-3 text-sm font-medium tracking-wide text-ink transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {status === 'scanning' ? 'SCANNING…' : 'SCAN'}
            </motion.button>
          </form>

          {status === 'error' && <p className="mt-3 text-xs text-threat">{error}</p>}
        </motion.div>

        {/* Results */}
        <AnimatePresence>
          {status === 'done' && report && (
            <motion.div
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.4 }}
              className="mt-8 overflow-hidden rounded-2xl border border-line bg-panel/80"
            >
              <div className="flex flex-col items-center gap-6 border-b border-line px-6 py-8 sm:flex-row sm:justify-between">
                <div>
                  <div className="text-[11px] tracking-[0.2em] text-fog">TARGET</div>
                  <div className="mt-1 max-w-xs break-all font-display text-lg text-mist">
                    {report.target}
                  </div>
                </div>
                <Gauge malicious={report.malicious} suspicious={report.suspicious} total={report.total} />
              </div>

              <div className="max-h-80 overflow-y-auto">
                {report.vendors.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-fog">
                    No vendor-level detail returned for this target.
                  </p>
                ) : (
                  report.vendors.map((v, i) => (
                    <VendorRow key={v.name} name={v.name} category={v.category} result={v.result} index={i} />
                  ))
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        <RecentFeed />

        <footer className="mt-10 text-center text-[11px] tracking-wide text-fog/60">
          Verdicts sourced from VirusTotal. Results reflect third-party vendor engines, not
          a guarantee of safety.
        </footer>
      </div>
    </div>
  );
}
