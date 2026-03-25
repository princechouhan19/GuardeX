// pages/url-check.js
import { useState } from 'react';
import { analyzeUrl } from '../services/api';
import styles from '../features/urlchecker/styles/urlchecker.module.scss';

const VERDICT_CONFIG = {
  phishing:   { label: 'PHISHING',   color: '#ff2d55', icon: '✕' },
  suspicious: { label: 'SUSPICIOUS', color: '#ffb830', icon: '⚠' },
  safe:       { label: 'SAFE',       color: '#00e676', icon: '✓' },
};

function RiskMeter({ score }) {
  const angle = (score / 100) * 180;
  const color = score >= 60 ? '#ff2d55' : score >= 35 ? '#ffb830' : '#00e676';
  return (
    <div className={styles.meter}>
      <svg viewBox="0 0 120 65" className={styles.meterSvg}>
        {/* Track */}
        <path d="M 10 60 A 50 50 0 0 1 110 60" stroke="#1a2035" strokeWidth="10" fill="none" strokeLinecap="round" />
        {/* Fill */}
        <path
          d="M 10 60 A 50 50 0 0 1 110 60"
          stroke={color}
          strokeWidth="10"
          fill="none"
          strokeLinecap="round"
          strokeDasharray="157"
          strokeDashoffset={157 - (score / 100) * 157}
          style={{ transition: 'stroke-dashoffset 0.8s ease, stroke 0.3s' }}
        />
        <text x="60" y="56" textAnchor="middle" fill={color} fontSize="18" fontWeight="700" fontFamily="monospace">
          {score}%
        </text>
        <text x="60" y="64" textAnchor="middle" fill="#4a5568" fontSize="7" fontFamily="monospace">
          RISK SCORE
        </text>
      </svg>
    </div>
  );
}

export default function UrlCheck() {
  const [url,    setUrl]    = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error,  setError]  = useState('');

  const handleCheck = async () => {
    if (!url.trim()) return;
    setLoading(true); setError(''); setResult(null);
    try {
      const data = await analyzeUrl(url.trim());
      setResult(data);
    } catch {
      setError('URL check failed. Make sure the server is running.');
    } finally {
      setLoading(false);
    }
  };

  const cfg = result ? VERDICT_CONFIG[result.verdict] : null;

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <p className={styles.eyebrow}>PHISHING DETECTOR</p>
        <h1 className={styles.title}>URL Analyzer</h1>
        <p className={styles.subtitle}>
          Check any link before you click it. Our engine analyzes domain patterns, TLD reputation, shorteners, and phishing keywords.
        </p>
      </header>

      <div className={styles.inputCard}>
        <div className={styles.inputRow}>
          <span className={styles.urlIcon}>⛓</span>
          <input
            className={styles.urlInput}
            placeholder="https://example.com or paste any suspicious link…"
            value={url}
            onChange={e => setUrl(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleCheck()}
          />
          <button
            className={styles.checkBtn}
            onClick={handleCheck}
            disabled={loading || !url.trim()}
          >
            {loading ? 'Checking…' : 'Analyze'}
          </button>
        </div>
        {error && <p className={styles.error}>{error}</p>}

        <div className={styles.samples}>
          {['bit.ly/secure-bank', 'sbi-login-secure.xyz', 'kyc-update-bank.in', 'google.com'].map(s => (
            <button key={s} className={styles.sampleChip} onClick={() => { setUrl(s); setResult(null); }}>
              {s}
            </button>
          ))}
        </div>
      </div>

      {result && (
        <div className={styles.resultCard} style={{ '--c': cfg.color }}>
          <div className={styles.resultHeader}>
            <div>
              <span className={styles.resultIcon}>{cfg.icon}</span>
              <span className={styles.resultLabel}>{cfg.label}</span>
              <span className={styles.threatTag}>{result.threat_level} Risk</span>
            </div>
            <RiskMeter score={result.risk_score} />
          </div>

          <div className={styles.urlDisplay}>
            <span className={styles.urlMono}>{result.url}</span>
          </div>

          {result.reasons?.length > 0 && (
            <div className={styles.reasons}>
              <p className={styles.reasonsLabel}>Why this URL is flagged:</p>
              <ul>
                {result.reasons.map((r, i) => (
                  <li key={i}><span>▸</span>{r}</li>
                ))}
              </ul>
            </div>
          )}

          {result.verdict === 'safe' && (
            <p className={styles.safeMsg}>✓ No major red flags detected. Still, verify the source before entering any personal information.</p>
          )}
        </div>
      )}
    </div>
  );
}
