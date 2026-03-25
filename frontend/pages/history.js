// pages/history.js
import { useEffect, useState } from 'react';
import { getHistory, deleteHistory } from '../services/api';
import styles from '../features/dashboard/styles/history.module.scss';

const BADGE = {
  fraud:      { color: '#ff2d55', bg: 'rgba(255,45,85,0.12)'  },
  suspicious: { color: '#ffb830', bg: 'rgba(255,184,48,0.1)'  },
  genuine:    { color: '#00e676', bg: 'rgba(0,230,118,0.08)'  },
};

export default function History() {
  const [data,    setData]    = useState(null);
  const [loading, setLoading] = useState(true);
  const [filter,  setFilter]  = useState('');
  const [page,    setPage]    = useState(1);

  const load = (p = 1, cls = filter) => {
    setLoading(true);
    getHistory({ page: p, limit: 20, ...(cls ? { classification: cls } : {}) })
      .then(setData)
      .catch(console.error)
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(1, filter); }, [filter]);

  const handleDelete = async () => {
    if (!confirm('Clear all scan history?')) return;
    await deleteHistory();
    load(1);
  };

  const scans      = data?.scans || [];
  const pagination = data?.pagination || {};

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <div>
          <p className={styles.eyebrow}>SCAN RECORDS</p>
          <h1 className={styles.title}>History</h1>
        </div>
        <div className={styles.headerActions}>
          <select
            className={styles.filterSelect}
            value={filter}
            onChange={e => { setFilter(e.target.value); setPage(1); }}
          >
            <option value="">All</option>
            <option value="fraud">Fraud</option>
            <option value="suspicious">Suspicious</option>
            <option value="genuine">Genuine</option>
          </select>
          <button className={styles.deleteBtn} onClick={handleDelete}>
            Clear History
          </button>
        </div>
      </header>

      {loading ? (
        <div className={styles.loading}>Loading records…</div>
      ) : scans.length === 0 ? (
        <div className={styles.empty}>No scan records found.</div>
      ) : (
        <>
          <div className={styles.table}>
            <div className={styles.tableHead}>
              <span>Message</span>
              <span>Classification</span>
              <span>Confidence</span>
              <span>Source</span>
              <span>Date</span>
            </div>
            {scans.map(scan => {
              const b = BADGE[scan.classification] || {};
              return (
                <div key={scan._id} className={styles.tableRow}>
                  <span className={styles.msgCell} title={scan.message}>
                    {scan.message.slice(0, 70)}{scan.message.length > 70 ? '…' : ''}
                  </span>
                  <span>
                    <span
                      className={styles.badge}
                      style={{ color: b.color, background: b.bg }}
                    >
                      {scan.classification}
                    </span>
                  </span>
                  <span className={styles.conf} style={{ color: b.color }}>
                    {scan.confidence}%
                  </span>
                  <span className={styles.source}>{scan.source}</span>
                  <span className={styles.date}>
                    {new Date(scan.createdAt).toLocaleDateString()}
                  </span>
                </div>
              );
            })}
          </div>

          {pagination.pages > 1 && (
            <div className={styles.pagination}>
              {Array.from({ length: pagination.pages }, (_, i) => i + 1).map(p => (
                <button
                  key={p}
                  className={`${styles.pageBtn} ${p === page ? styles.activePage : ''}`}
                  onClick={() => { setPage(p); load(p); }}
                >
                  {p}
                </button>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
