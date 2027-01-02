import axios from "axios";

const baseURL = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export const api = axios.create({
  baseURL,
  timeout: 60000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("soc_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !error.config?.url?.includes("/auth/login")) {
      localStorage.removeItem("soc_token");
      localStorage.removeItem("soc_user");
      window.dispatchEvent(new Event("soc:unauthorized"));
    }
    return Promise.reject(error);
  }
);

export function getApiError(err) {
  return (
    err?.response?.data?.detail ||
    err?.message ||
    "Unexpected network error communicating with the SOC API."
  );
}
