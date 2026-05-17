const isBrowser = typeof window !== "undefined";
const DEFAULT_API_ORIGIN =
  process.env.NODE_ENV === "development"
    ? "http://localhost:5000"
    : (isBrowser ? window.location.origin : "http://localhost:5000");

export const API_ORIGIN =
  (process.env.REACT_APP_API_ORIGIN || DEFAULT_API_ORIGIN).replace(/\/+$/, "");
export const API_BASE_URL = `${API_ORIGIN}/api`;
export const AUTH_API_BASE_URL = `${API_BASE_URL}/auth`;
export const SOCKET_URL =
  (process.env.REACT_APP_SOCKET_URL || API_ORIGIN).replace(/\/+$/, "");

function normalizePath(path) {
  if (!path) {
    return "";
  }

  return path.startsWith("/") ? path : `/${path}`;
}

function buildApiUrl(path) {
  const normalizedPath = normalizePath(path);

  if (normalizedPath.startsWith("/api/")) {
    return `${API_ORIGIN}${normalizedPath}`;
  }

  return `${API_BASE_URL}${normalizedPath}`;
}

async function parseResponse(response) {
  const contentType = response.headers.get("content-type") || "";

  if (contentType.includes("application/json")) {
    return response.json();
  }

  const text = await response.text();
  return text ? { message: text } : null;
}

export async function apiFetch(path, { method = "GET", body, token } = {}) {
  const headers = new Headers();
  let payload = body;
  const url = buildApiUrl(path);

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  if (body && !(body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
    payload = JSON.stringify(body);
  }

  let response;

  try {
    response = await fetch(url, {
      method,
      headers,
      body: payload
    });
  } catch {
    throw new Error(`Cannot reach the backend at ${API_ORIGIN}.`);
  }

  const data = await parseResponse(response);

  if (!response.ok) {
    throw new Error(data?.message || "Request failed.");
  }

  return data;
}

export function authFetch(path, options) {
  return apiFetch(`/auth${normalizePath(path)}`, options);
}

export async function fetchWithAuth(path, token) {
  const headers = new Headers();
  const url = buildApiUrl(path);

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let response;

  try {
    response = await fetch(url, {
      method: "GET",
      headers
    });
  } catch {
    throw new Error(`Cannot reach the backend at ${API_ORIGIN}.`);
  }

  if (!response.ok) {
    const data = await parseResponse(response);
    throw new Error(data?.message || "Request failed.");
  }

  return response.blob();
}

export function apiFetchBlob(path, { token } = {}) {
  return fetchWithAuth(path, token);
}

export function resolveAssetUrl(path) {
  if (!path) {
    return "";
  }

  try {
    return new URL(path, API_ORIGIN).toString();
  } catch {
    return path;
  }
}
