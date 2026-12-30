import axios from "axios";

// Same-origin API: the Node backend serves /api/* from app.alexanders.life.
// No separate backend URL is required.
export const BACKEND_URL = "";
export const API = "/api";

export const api = axios.create({ baseURL: API, withCredentials: true });

export function publicShareUrl(type, id) {
  return `/api/public/share/${type}/${id}`;
}

/**
 * Pull a human-readable message out of an Axios error. The Node backend
 * responds with { error, message }; older shapes (detail / msg) are still
 * handled so a network or unexpected error never shows a blank screen.
 */
export function apiMessage(error, fallback = "Something went wrong. Please try again.") {
  const data = error?.response?.data;
  if (!data) {
    return error?.message === "Network Error"
      ? "Cannot reach Alexander. Please try again."
      : fallback;
  }
  if (typeof data === "string") return data;
  if (typeof data.message === "string") return data.message;
  if (typeof data.msg === "string") return data.msg;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail)) {
    return data.detail.map((e) => (typeof e?.msg === "string" ? e.msg : "")).filter(Boolean).join(" ") || fallback;
  }
  return fallback;
}

export function apiCode(error) {
  const data = error?.response?.data;
  return data && typeof data === "object" ? data.error || data.code : null;
}

export function resolveMedia(url) {
  if (!url) return null;
  return url.startsWith("/api/") ? `${BACKEND_URL}${url}` : url;
}
