// pages/analyze.js — Interactive 5-Layer Scan with live layer animation
import { useState, useEffect, useRef } from 'react';
import { analyzeMessage } from '../services/api';
import ResultCard from '../features/analyzer/components/ResultCard';
import styles from '../features/analyzer/styles/analyzer.module.scss';

const SAMPLES = [
  { label: '🚨 Fraud',     text: '₹5000 debited from your account. Click here to reverse: bit.ly/secure-bank' },
  { label: '🔐 OTP Scam',  text: 'Your OTP is 483920 for SBI transaction. Share it with our agent to reverse unauthorized debit.' },
  { label: '🎰 Lottery',   text: 'Congratulations! You won ₹25 lakh. Claim now: prize-india-win.xyz' },
  { label: '✅ Genuine',   text: 'Your order #45892 has been shipped. Expected delivery by Thursday.' },
  { label: '💬 Casual',    text: 'Hi, are you coming to the meeting at 5 PM?' },
];

// Layer definitions for the animated scan display
const LAYERS = [
  { id: 'rule',  label: 'Rule Engine',       icon: '⚡', desc: 'Keyword & pattern analysis',        color: '#00b4ff' },
  { id: 'otp',   label: 'OTP Detector',      icon: '🔐', desc: 'OTP & transaction pattern scan',   color: '#a855f7' },
  { id: 'email', label: 'Email Analyzer',    icon: '📧', desc: 'Header & SPF/DKIM analysis',        color: '#22d3ee' },
  { id: 'ml',    label: 'ML Model',          icon: '🤖', desc: 'Trained NLP classifier',            color: '#f59e0b' },
  { id: 'ai',    label: 'Mistral AI',        icon: '◈',  desc: 'LLM contextual reasoning',          color: '#ff2d55' },
  { id: 'url',   label: 'URL Scanner',       icon: '🔗', desc: 'URLhaus + PhishTank + heuristics',  color: '#00e676' },
];

function LayerRow({ layer, state, score }) {
  // state: 'idle' | 'scanning' | 'done'
  const isDone     = state === 'done';
  const isScanning = state === 'scanning';
  const risk       = score ?? null;
  const barWidth   = isDone && risk !== null ? Math.min(risk, 100) + '%' : '0%';
  const barColor   = risk === null ? layer.color
    : risk >= 65 ? '#ff2d55' : risk >= 30 ? '#ffb830' : '#00e676';

  return (
    <div className={`${styles.layerRow} ${isDone ? styles.layerDone : ''} ${isScanning ? styles.layerScanning : ''}`}>
      <div className={styles.layerIcon} style={{ color: layer.color }}>{layer.icon}</div>
      <div className={styles.layerBody}>
        <div className={styles.layerHeader}>
          <span className={styles.layerLabel}>{layer.label}</span>
          <span className={styles.layerDesc}>{layer.desc}</span>
          {isDone && risk !== null && (
            <span className={styles.layerScore} style={{ color: barColor }}>{risk}%</span>
          )}
          {isScanning && <span className={styles.layerPulse} />}
        </div>
        <div className={styles.layerBar}>
          <div
            className={styles.layerBarFill}
            style={{ width: barWidth, background: barColor, transition: isDone ? 'width 0.7s ease' : 'none' }}
          />
        </div>
      </div>
      <div className={`${styles.layerStatus} ${styles['layerStatus_' + state]}`}>
        {state === 'idle'     && '○'}
        {state === 'scanning' && <span className={styles.spinner} />}
        {state === 'done'     && (risk !== null && risk >= 62 ? '✕' : risk >= 28 ? '⚠' : '✓')}
      </div>
    </div>
  );
}

export default function Analyzer() {
  const [message, setMessage] = useState('');
  const [result,  setResult]  = useState(null);
  const [error,   setError]   = useState('');
  const [scanning, setScanning] = useState(false);
  // layerStates: { rule: 'idle'|'scanning'|'done', ... }
  const [layerStates, setLayerStates] = useState(() =>
    Object.fromEntries(LAYERS.map(l => [l.id, 'idle']))
  );
  const [layerScores, setLayerScores] = useState({});
  const scanRef = useRef(false);

  const resetLayers = () => {
    setLayerStates(Object.fromEntries(LAYERS.map(l => [l.id, 'idle'])));
    setLayerScores({});
  };

  const animateLayers = async (resultData) => {
    // Animate each layer sequentially, then all done
    const delays = [0, 120, 240, 400, 600, 500]; // staggered reveal
    const scores = resultData?.layer_scores || {};

    for (let i = 0; i < LAYERS.length; i++) {
      const id = LAYERS[i].id;
      await new Promise(r => setTimeout(r, delays[i]));
      if (!scanRef.current) return;
      setLayerStates(prev => ({ ...prev, [id]: 'scanning' }));
      await new Promise(r => setTimeout(r, 350 + Math.random() * 200));
      if (!scanRef.current) return;

      // Map score from result
      let s = null;
      if (id === 'rule')  s = scores.rule  ?? null;
      if (id === 'otp')   s = scores.otp   ?? null;
      if (id === 'email') s = scores.email ?? null;
      if (id === 'ml')    s = scores.ml    ?? null;
      if (id === 'ai')    s = scores.ai_adj !== undefined ? Math.max(0, 50 + (scores.ai_adj ?? 0)) : null;
      if (id === 'url')   s = scores.url   ?? null;

      setLayerScores(prev => ({ ...prev, [id]: s }));
      setLayerStates(prev => ({ ...prev, [id]: 'done' }));
    }
  };

  const handleScan = async () => {
    if (!message.trim() || scanning) return;
    setScanning(true);
    setError('');
    setResult(null);
    resetLayers();
    scanRef.current = true;

    // Start all layers showing as scanning immediately
    setLayerStates(Object.fromEntries(LAYERS.map(l => [l.id, 'idle'])));

    try {
      // Kick off API call and layer animation together
      const apiPromise = analyzeMessage(message.trim());

      // Start animating layer 1+2+3 immediately (they're synchronous on server)
      const animate = async () => {
        for (const id of ['rule', 'otp', 'email']) {
          setLayerStates(prev => ({ ...prev, [id]: 'scanning' }));
          await new Promise(r => setTimeout(r, 300));
        }
        setLayerStates(prev => ({ ...prev, ml: 'scanning', ai: 'scanning', url: 'scanning' }));
      };
      animate();

      const data = await apiPromise;
      scanRef.current = false;
      setResult(data);
      await animateLayers(data);
    } catch (e) {
      setError('Scan failed — is the backend running? (cd backend && npm run dev)');
      resetLayers();
    } finally {
      setScanning(false);
      scanRef.current = false;
    }
  };

  useEffect(() => () => { scanRef.current = false; }, []);

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <p className={styles.eyebrow}>THREAT ANALYZER</p>
        <h1 className={styles.title}>Message Scanner</h1>
        <p className={styles.subtitle}>
          5-layer hybrid detection — Rule engine → OTP detector → Email analyzer → ML model → Mistral AI
        </p>
      </header>

      <div className={styles.grid}>
        {/* ── Left: input ── */}
        <div className={styles.inputSection}>
          <div className={styles.textareaWrap}>
            <textarea
              className={styles.textarea}
              placeholder="Paste any SMS, email, WhatsApp, or OTP message…"
              value={message}
              onChange={e => setMessage(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) handleScan(); }}
              maxLength={2000}
              rows={7}
            />
            <span className={styles.charCount}>{message.length}/2000</span>
          </div>

          <div className={styles.actions}>
            <button className={styles.scanBtn} onClick={handleScan} disabled={scanning || !message.trim()}>
              {scanning
                ? <><span className={styles.spinner} /> Scanning 5 layers…</>
                : <><span>⌖</span> Scan Message</>}
            </button>
            <button className={styles.clearBtn} onClick={() => { setMessage(''); setResult(null); resetLayers(); }}>
              Clear
            </button>
          </div>

          <div className={styles.samples}>
            <span className={styles.samplesLabel}>Try:</span>
            {SAMPLES.map((s, i) => (
              <button key={i} className={styles.sampleChip}
                onClick={() => { setMessage(s.text); setResult(null); resetLayers(); }}>
                {s.label}
              </button>
            ))}
          </div>

          {error && <div className={styles.error}>{error}</div>}
        </div>

        {/* ── Right: layer visualizer ── */}
        <div className={styles.layersPanel}>
          <div className={styles.layersPanelHeader}>
            <span className={styles.eyebrow}>DETECTION LAYERS</span>
            {scanning && <span className={styles.scanningBadge}>SCANNING</span>}
            {result && !scanning && <span className={styles.doneBadge}>COMPLETE</span>}
          </div>
          <div className={styles.layersList}>
            {LAYERS.map(layer => (
              <LayerRow
                key={layer.id}
                layer={layer}
                state={layerStates[layer.id]}
                score={layerScores[layer.id] ?? null}
              />
            ))}
          </div>

          {/* Final verdict bar */}
          {result && !scanning && (
            <div className={styles.verdictBar} data-verdict={result.classification}>
              <div className={styles.verdictLabel}>
                {result.classification === 'fraud'      && '🚨 FRAUD'}
                {result.classification === 'suspicious' && '⚠ SUSPICIOUS'}
                {result.classification === 'genuine'    && '✓ GENUINE'}
              </div>
              <div className={styles.verdictConf}>{result.confidence}% confidence</div>
              <div className={styles.verdictModel}>{result.model_used}</div>
            </div>
          )}
        </div>
      </div>

      {result && <ResultCard result={result} message={message} />}
    </div>
  );
}
