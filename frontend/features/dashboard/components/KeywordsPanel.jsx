// features/dashboard/components/KeywordsPanel.jsx
import styles from './KeywordsPanel.module.scss';

export default function KeywordsPanel({ keywords }) {
  if (!keywords.length) {
    return <p className={styles.empty}>No data yet. Start scanning messages.</p>;
  }
  const max = keywords[0]?.count || 1;
  return (
    <ul className={styles.list}>
      {keywords.map(({ keyword, count }) => (
        <li key={keyword} className={styles.item}>
          <div className={styles.labelRow}>
            <span className={styles.keyword}>{keyword}</span>
            <span className={styles.count}>{count}</span>
          </div>
          <div className={styles.bar}>
            <div
              className={styles.fill}
              style={{ width: `${(count / max) * 100}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}
