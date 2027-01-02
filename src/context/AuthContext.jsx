import { createContext, useContext, useEffect, useState } from "react";
import { api } from "../api/client.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => localStorage.getItem("soc_token"));
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem("soc_user");
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const handleUnauthorized = () => {
      setToken(null);
      setUser(null);
    };
    window.addEventListener("soc:unauthorized", handleUnauthorized);
    return () => window.removeEventListener("soc:unauthorized", handleUnauthorized);
  }, []);

  useEffect(() => {
    if (token && !user) {
      setLoading(true);
      api
        .get("/auth/me")
        .then((res) => {
          setUser(res.data);
          localStorage.setItem("soc_user", JSON.stringify(res.data));
        })
        .catch(() => {
          localStorage.removeItem("soc_token");
          setToken(null);
        })
        .finally(() => setLoading(false));
    }
  }, [token, user]);

  const login = async (email, password) => {
    const res = await api.post("/auth/login", { email, password });
    localStorage.setItem("soc_token", res.data.access_token);
    localStorage.setItem("soc_user", JSON.stringify(res.data.user));
    setToken(res.data.access_token);
    setUser(res.data.user);
    return res.data.user;
  };

  const register = async (fullName, email, password) => {
    const res = await api.post("/auth/register", {
      full_name: fullName,
      email,
      password,
    });
    localStorage.setItem("soc_token", res.data.access_token);
    localStorage.setItem("soc_user", JSON.stringify(res.data.user));
    setToken(res.data.access_token);
    setUser(res.data.user);
    return res.data.user;
  };

  const logout = () => {
    localStorage.removeItem("soc_token");
    localStorage.removeItem("soc_user");
    setToken(null);
    setUser(null);
  };

  const canApprove = user?.role === "lead" || user?.role === "admin";

  return (
    <AuthContext.Provider value={{ token, user, loading, canApprove, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
