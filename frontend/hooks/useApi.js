// hooks/useApi.js — reusable fetch hook with loading/error state
import { useState, useCallback } from 'react';

export function useApi(apiFn) {
  const [loading, setLoading] = useState(false);
  const [error,   setError]   = useState(null);
  const [data,    setData]    = useState(null);

  const execute = useCallback(async (...args) => {
    setLoading(true);
    setError(null);
    try {
      const result = await apiFn(...args);
      setData(result);
      return result;
    } catch (e) {
      setError(e.message || 'Request failed');
      return null;
    } finally {
      setLoading(false);
    }
  }, [apiFn]);

  return { loading, error, data, execute };
}
