// pages/index.js
import { useEffect, useState } from 'react';
import { getStats } from '../services/api';
import StatCard from '../features/dashboard/components/StatCard';
import TrendChart from '../features/dashboard/components/TrendChart';
import KeywordsPanel from '../features/dashboard/components/KeywordsPanel';
import styles from '../features/dashboard/styles/dashboard.module.scss';

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getStats()
      .then(setStats)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className={styles.loading}>Loading intelligence...</div>;

  const detectionRate = stats?.total
    ? Math.round((stats.fraud / stats.total) * 100)
    : 0;

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <div>
          <p className={styles.eyebrow}>THREAT INTELLIGENCE</p>
          <h1 className={styles.title}>GuardeX Dashboard</h1>
        </div>
        <div className={styles.liveTag}>
          <span className={styles.liveDot} />
          LIVE
        </div>
      </header>

      <section className={styles.statsGrid}>
        <StatCard
          label="Total Scanned"
          value={stats?.total ?? 0}
          icon="⬡"
          color="blue"
        />
        <StatCard
          label="Fraud Detected"
          value={stats?.fraud ?? 0}
          icon="⚠"
          color="red"
          sub={`${detectionRate}% detection rate`}
        />
        <StatCard
          label="Suspicious"
          value={stats?.suspicious ?? 0}
          icon="◎"
          color="amber"
        />
        <StatCard
          label="Safe Messages"
          value={stats?.genuine ?? 0}
          icon="✓"
          color="green"
        />
      </section>

      <section className={styles.chartsRow}>
        <div className={styles.chartCard}>
          <h2 className={styles.cardTitle}>Scan Activity — Last 7 Days</h2>
          <TrendChart data={stats?.last7Days ?? []} />
        </div>
        <div className={styles.sidePanel}>
          <h2 className={styles.cardTitle}>Top Threat Keywords</h2>
          <KeywordsPanel keywords={stats?.topKeywords ?? []} />
        </div>
      </section>
    </div>
  );
}
