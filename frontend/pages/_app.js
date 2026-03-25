// pages/_app.js
import '../styles/global.scss';
import Sidebar from '../components/Layout/Sidebar';
import styles from '../components/Layout/Layout.module.scss';

export default function App({ Component, pageProps }) {
  return (
    <div className={styles.shell}>
      <Sidebar />
      <main className={styles.main}>
        <Component {...pageProps} />
      </main>
    </div>
  );
}
