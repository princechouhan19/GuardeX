// features/analyzer/components/ResultCard.jsx
import styles from './ResultCard.module.scss';

const VERDICT_CONFIG = {
  fraud:      { label: 'FRAUD',      color: '#ff2d55', bg: 'rgba(255,45,85,0.08)',   icon: '✕', border: 'rgba(255,45,85,0.3)'   },
  suspicious: { label: 'SUSPICIOUS', color: '#ffb830', bg: 'rgba(255,184,48,0.08)',  icon: '⚠', border: 'rgba(255,184,48,0.3)'  },
  genuine:    { label: 'GENUINE',    color: '#00e676', bg: 'rgba(0,230,118,0.07)',   icon: '✓', border: 'rgba(0,230,118,0.25)'  },
  unknown:    { label: 'UNKNOWN',    color: '#8892a4', bg: 'rgba(136,146,164,0.08)', icon: '?', border: 'rgba(136,146,164,0.2)' },
};

function ConfidenceBar({ value, color }) {
  return (
    <div className={styles.barWrap}>
      <div className={styles.barTrack}>
        <div
          className={styles.barFill}
          style={{ width: `${value}%`, background: color }}
        />
      </div>
      <span className={styles.barLabel} style={{ color }}>{value}%</span>
    </div>
  );
}

function HighlightedMessage({ message, keywords }) {
  if (!keywords?.length) return <p className={styles.rawMsg}>{message}</p>;

  const pattern = new RegExp(`(${keywords.map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
  const parts   = message.split(pattern);

  return (
    <p className={styles.rawMsg}>
      {parts.map((part, i) =>
        keywords.some(k => k.toLowerCase() === part.toLowerCase())
          ? <mark key={i} className={styles.highlight}>{part}</mark>
          : part
      )}
    </p>
  );
}

export default function ResultCard({ result, message }) {
  const cfg = VERDICT_CONFIG[result.classification] || VERDICT_CONFIG.unknown;

  return (
    <div
      className={styles.card}
      style={{ '--c': cfg.color, '--bg': cfg.bg, '--border': cfg.border }}
    >
      {/* Header */}
      <div className={styles.header}>
        <div className={styles.verdictBadge}>
          <span className={styles.verdictIcon}>{cfg.icon}</span>
          <span className={styles.verdictLabel}>{cfg.label}</span>
        </div>
        <div className={styles.meta}>
          <span className={styles.threatTag}>{result.threat_level} Risk</span>
          <span className={styles.modelTag}>{result.model_used}</span>
        </div>
      </div>

      {/* Confidence */}
      <div className={styles.section}>
        <div className={styles.sectionLabel}>Detection Confidence</div>
        <ConfidenceBar value={result.confidence} color={cfg.color} />
        {result.ml_score !== null && result.ml_score !== undefined && (
          <div className={styles.subScores}>
            <span>ML Score: <strong>{result.ml_score}%</strong></span>
            <span>Rule Score: <strong>{result.rule_score}%</strong></span>
          </div>
        )}
      </div>

      {/* AI Explanation */}
      {result.ai_explanation && (
        <div className={styles.section}>
          <div className={styles.sectionLabel}>AI Analysis</div>
          <div className={styles.aiBox}>
            <span className={styles.aiIcon}>◈</span>
            <p>{result.ai_explanation}</p>
          </div>
          {result.fraud_type && (
            <p className={styles.fraudType}>
              Fraud type: <strong>{result.fraud_type}</strong>
            </p>
          )}
        </div>
      )}

      {/* Detection Reasons */}
      {result.reasons?.length > 0 && (
        <div className={styles.section}>
          <div className={styles.sectionLabel}>Why flagged</div>
          <ul className={styles.reasonsList}>
            {result.reasons.map((r, i) => (
              <li key={i}><span className={styles.bullet}>▸</span>{r}</li>
            ))}
          </ul>
        </div>
      )}

      {/* URLs Analyzed */}
      {result.urls_analyzed?.length > 0 && (
        <div className={styles.section}>
          <div className={styles.sectionLabel}>URLs Found ({result.urls_analyzed.length})</div>
          {result.urls_analyzed.map((u, i) => (
            <div key={i} className={styles.urlRow}>
              <span
                className={styles.urlVerdict}
                data-verdict={u.verdict}
              >
                {u.verdict.toUpperCase()}
              </span>
              <span className={styles.urlText}>{u.url}</span>
              <span className={styles.urlScore}>{u.risk_score}%</span>
            </div>
          ))}
        </div>
      )}

      {/* Highlighted Message */}
      {result.suspicious_keywords?.length > 0 && (
        <div className={styles.section}>
          <div className={styles.sectionLabel}>Suspicious keywords highlighted</div>
          <div className={styles.msgBox}>
            <HighlightedMessage message={message} keywords={result.suspicious_keywords} />
          </div>
        </div>
      )}

      {/* Safety Tip */}
      {result.safety_tip && (
        <div className={styles.safetyTip}>
          <span>💡</span>
          <p>{result.safety_tip}</p>
        </div>
      )}
    </div>
  );
}
