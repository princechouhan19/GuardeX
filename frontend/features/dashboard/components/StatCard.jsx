// features/dashboard/components/StatCard.jsx
import styles from './StatCard.module.scss';

const COLOR_MAP = {
  blue:  { accent: '#00b4ff', glow: 'rgba(0,180,255,0.15)' },
  red:   { accent: '#ff2d55', glow: 'rgba(255,45,85,0.12)'  },
  amber: { accent: '#ffb830', glow: 'rgba(255,184,48,0.12)' },
  green: { accent: '#00e676', glow: 'rgba(0,230,118,0.1)'   },
};

export default function StatCard({ label, value, icon, color, sub }) {
  const { accent, glow } = COLOR_MAP[color] || COLOR_MAP.blue;
  return (
    <div className={styles.card} style={{ '--accent': accent, '--glow': glow }}>
      <div className={styles.iconWrap}>
        <span className={styles.icon}>{icon}</span>
      </div>
      <div className={styles.body}>
        <div className={styles.value}>{value.toLocaleString()}</div>
        <div className={styles.label}>{label}</div>
        {sub && <div className={styles.sub}>{sub}</div>}
      </div>
    </div>
  );
}
