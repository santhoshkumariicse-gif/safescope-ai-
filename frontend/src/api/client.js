import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api/v1';

// Keep short-lived access token strictly in JS memory (never in localStorage).
// Refresh tokens stay exclusively in HttpOnly SameSite cookies managed by the backend.
let inMemoryAccessToken = null;
let refreshPromise = null;

export function setAccessToken(token) {
  inMemoryAccessToken = token || null;
}

export function getAccessToken() {
  return inMemoryAccessToken;
}

export function readCookie(name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  if (inMemoryAccessToken) {
    config.headers.Authorization = `Bearer ${inMemoryAccessToken}`;
  }
  const csrf = readCookie('safescope_csrf');
  if (csrf) {
    config.headers['X-CSRF-Token'] = csrf;
  }
  return config;
});

const NO_REFRESH_PATHS = [
  '/auth/login',
  '/auth/register',
  '/auth/refresh',
  '/auth/mfa/verify',
  '/auth/logout',
];

export async function refreshAccessToken() {
  if (!refreshPromise) {
    const csrf = readCookie('safescope_csrf');
    refreshPromise = axios
      .post(
        `${API_BASE_URL}/auth/refresh`,
        {},
        {
          withCredentials: true,
          headers: csrf ? { 'X-CSRF-Token': csrf } : {},
          timeout: 15000,
        }
      )
      .then((res) => {
        const nextToken = res.data?.access_token || null;
        setAccessToken(nextToken);
        return res.data;
      })
      .finally(() => {
        refreshPromise = null;
      });
  }
  return refreshPromise;
}

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    const url = original?.url || '';
    const skipRefresh = NO_REFRESH_PATHS.some((p) => url.includes(p));

    if (error.response?.status === 401 && original && !original._retried && !skipRefresh) {
      original._retried = true;
      try {
        const refreshed = await refreshAccessToken();
        if (refreshed?.access_token) {
          original.headers.Authorization = `Bearer ${refreshed.access_token}`;
          return api(original);
        }
      } catch {
        // Fall through to unauthorized event
      }
    }

    if (error.response?.status === 401 && !skipRefresh) {
      setAccessToken(null);
      localStorage.removeItem('safescope_token');
      localStorage.removeItem('safescope_user');
      window.dispatchEvent(new Event('safescope:unauthorized'));
    }
    return Promise.reject(error);
  }
);

export function extractErrorMessage(err, fallback = 'An unexpected error occurred.') {
  if (!err) return fallback;
  if (!err.response) {
    return 'API unavailable. Confirm the SafeScope backend service is running.';
  }
  const status = err.response.status;
  const detail = err.response?.data?.detail;
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    return detail.map((d) => d.msg || JSON.stringify(d)).join('; ');
  }
  if (status === 401) return 'Authentication required or session expired. Please sign in again.';
  if (status === 403) return 'Permission denied. Your role or organization cannot access this resource.';
  if (status >= 500) return 'Server error while loading live data. Please try again.';
  return err.message || fallback;
}

export default api;
