// components/Layout/Sidebar.jsx
import { useRouter } from 'next/router';
import Link from 'next/link';
import styles from './Sidebar.module.scss';

const NAV = [
  { href: '/',          icon: '⬡', label: 'Dashboard'  },
  { href: '/analyze',   icon: '⌖', label: 'Analyzer'   },
  { href: '/url-check', icon: '⛓', label: 'URL Check'  },
  { href: '/history',   icon: '◫', label: 'History'    },
];

export default function Sidebar() {
  const { pathname } = useRouter();
  return (
    <aside className={styles.sidebar}>
      <div className={styles.logo}>
        <span className={styles.logoIcon}>◈</span>
        <span className={styles.logoText}>Guard<em>eX</em></span>
      </div>

      <nav className={styles.nav}>
        {NAV.map(({ href, icon, label }) => (
          <Link
            key={href}
            href={href}
            className={`${styles.navItem} ${pathname === href ? styles.active : ''}`}
          >
            <span className={styles.navIcon}>{icon}</span>
            <span className={styles.navLabel}>{label}</span>
            {pathname === href && <span className={styles.activePip} />}
          </Link>
        ))}
      </nav>

      <div className={styles.bottom}>
        <div className={styles.statusDot} />
        <span>System Online</span>
      </div>
    </aside>
  );
}
