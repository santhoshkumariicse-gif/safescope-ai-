import React, { createContext, useContext, useEffect, useState } from 'react';
import api, { readCookie, refreshAccessToken, setAccessToken } from '../api/client';

// Sample/preview mode can ONLY be enabled explicitly in non-production dev builds.
// It is permanently disabled in production builds (import.meta.env.PROD === true).
export const DEMO_MODE_ALLOWED =
  !import.meta.env.PROD && import.meta.env.VITE_ENABLE_DEMO_MODE === 'true';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setTokenState] = useState(null);
  const [demoMode, setDemoMode] = useState(() => {
    if (!DEMO_MODE_ALLOWED) {
      localStorage.removeItem('safescope_demo');
      return false;
    }
    return localStorage.getItem('safescope_demo') === 'true';
  });
  const [sessionExpired, setSessionExpired] = useState(false);
  const [loading, setLoading] = useState(true);

  const applySession = (accessToken, userData) => {
    setAccessToken(accessToken);
    setTokenState(accessToken);
    setUser(userData);
    setDemoMode(false);
    setSessionExpired(false);
    localStorage.removeItem('safescope_demo');
    // Remove any legacy token previously saved in localStorage
    localStorage.removeItem('safescope_token');
    localStorage.removeItem('safescope_user');
  };

  useEffect(() => {
    const onUnauthorized = () => {
      setAccessToken(null);
      setTokenState(null);
      setUser(null);
      setDemoMode(false);
      setSessionExpired(true);
      localStorage.removeItem('safescope_demo');
    };
    window.addEventListener('safescope:unauthorized', onUnauthorized);
    return () => window.removeEventListener('safescope:unauthorized', onUnauthorized);
  }, []);

  useEffect(() => {
    localStorage.removeItem('safescope_token');
    if (!DEMO_MODE_ALLOWED) {
      localStorage.removeItem('safescope_demo');
    }
    if (DEMO_MODE_ALLOWED && demoMode) {
      setUser({
        id: 0,
        full_name: 'Demo Preview Analyst (NOT REAL DATA)',
        email: 'demo@safescope.local',
        role: 'analyst',
        is_active: true,
      });
      setLoading(false);
      return;
    }
    if (!readCookie('safescope_csrf')) {
      setLoading(false);
      return;
    }
    let active = true;
    refreshAccessToken()
      .then((data) => {
        if (!active) return;
        applySession(data.access_token, data.user);
      })
      .catch(() => {
        if (!active) return;
        setAccessToken(null);
        setTokenState(null);
        setUser(null);
        setSessionExpired(true);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const login = async (email, password) => {
    const res = await api.post('/auth/login', { email, password });
    if (res.data?.mfa_required) {
      return {
        mfa_required: true,
        mfa_challenge_token: res.data.mfa_challenge_token,
      };
    }
    applySession(res.data.access_token, res.data.user);
    return { mfa_required: false, user: res.data.user };
  };

  const verifyMfa = async (challengeToken, code) => {
    const res = await api.post('/auth/mfa/verify', {
      mfa_challenge_token: challengeToken,
      code,
    });
    applySession(res.data.access_token, res.data.user);
    return res.data.user;
  };

  const register = async (fullName, email, password, { organizationName = '', inviteToken = '' } = {}) => {
    const body = {
      full_name: fullName,
      email,
      password,
    };
    if (inviteToken.trim()) {
      body.invite_token = inviteToken.trim();
    } else if (organizationName.trim()) {
      body.organization_name = organizationName.trim();
    }
    const res = await api.post('/auth/register', body);
    applySession(res.data.access_token, res.data.user);
    return res.data.user;
  };

  const enterDemoMode = () => {
    if (!DEMO_MODE_ALLOWED) {
      localStorage.removeItem('safescope_demo');
      setDemoMode(false);
      return;
    }
    setAccessToken(null);
    setTokenState(null);
    const demoUser = {
      id: 0,
      full_name: 'Demo Preview Analyst (NOT REAL DATA)',
      email: 'demo@safescope.local',
      role: 'analyst',
      is_active: true,
    };
    localStorage.setItem('safescope_demo', 'true');
    setDemoMode(true);
    setSessionExpired(false);
    setUser(demoUser);
  };

  const logout = async () => {
    try {
      if (token && !demoMode) {
        await api.post('/auth/logout');
      }
    } catch {
      // Clear local session even if server is unreachable or token already expired
    }
    setAccessToken(null);
    localStorage.removeItem('safescope_token');
    localStorage.removeItem('safescope_user');
    localStorage.removeItem('safescope_demo');
    setTokenState(null);
    setUser(null);
    setDemoMode(false);
    setSessionExpired(false);
  };

  const effectiveDemoMode = DEMO_MODE_ALLOWED && demoMode;

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        demoMode: effectiveDemoMode,
        demoModeAllowed: DEMO_MODE_ALLOWED,
        sessionExpired,
        loading,
        isAuthenticated: Boolean(user && (token || effectiveDemoMode)),
        login,
        verifyMfa,
        register,
        applySession,
        enterDemoMode,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
