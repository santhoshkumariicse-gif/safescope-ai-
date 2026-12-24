import React, { createContext, useContext, useEffect, useState } from 'react';
import api from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem('safescope_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(() => localStorage.getItem('safescope_token'));
  const [demoMode, setDemoMode] = useState(() => localStorage.getItem('safescope_demo') === 'true');
  const [loading, setLoading] = useState(Boolean(localStorage.getItem('safescope_token')));

  useEffect(() => {
    const onUnauthorized = () => {
      setToken(null);
      setUser(null);
      setDemoMode(false);
    };
    window.addEventListener('safescope:unauthorized', onUnauthorized);
    return () => window.removeEventListener('safescope:unauthorized', onUnauthorized);
  }, []);

  useEffect(() => {
    if (!token || demoMode) {
      setLoading(false);
      return;
    }
    let active = true;
    api
      .get('/auth/me')
      .then((res) => {
        if (!active) return;
        setUser(res.data);
        localStorage.setItem('safescope_user', JSON.stringify(res.data));
      })
      .catch(() => {
        if (!active) return;
        localStorage.removeItem('safescope_token');
        localStorage.removeItem('safescope_user');
        setToken(null);
        setUser(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token, demoMode]);

  const login = async (email, password) => {
    const res = await api.post('/auth/login', { email, password });
    const { access_token, user: userData } = res.data;
    localStorage.setItem('safescope_token', access_token);
    localStorage.setItem('safescope_user', JSON.stringify(userData));
    localStorage.setItem('safescope_demo', 'false');
    setDemoMode(false);
    setToken(access_token);
    setUser(userData);
    return userData;
  };

  const register = async (fullName, email, password) => {
    const res = await api.post('/auth/register', {
      full_name: fullName,
      email,
      password,
    });
    const { access_token, user: userData } = res.data;
    localStorage.setItem('safescope_token', access_token);
    localStorage.setItem('safescope_user', JSON.stringify(userData));
    localStorage.setItem('safescope_demo', 'false');
    setDemoMode(false);
    setToken(access_token);
    setUser(userData);
    return userData;
  };

  const enterDemoMode = () => {
    const demoUser = {
      id: 0,
      full_name: 'Demo Preview Analyst (NOT REAL DATA)',
      email: 'demo@safescope.local',
      role: 'analyst',
      is_active: true,
    };
    localStorage.setItem('safescope_demo', 'true');
    setDemoMode(true);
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
    localStorage.removeItem('safescope_token');
    localStorage.removeItem('safescope_user');
    localStorage.removeItem('safescope_demo');
    setToken(null);
    setUser(null);
    setDemoMode(false);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        demoMode,
        loading,
        isAuthenticated: Boolean(user && (token || demoMode)),
        login,
        register,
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
