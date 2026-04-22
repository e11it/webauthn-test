import {
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";

const REFRESH_STORAGE_KEY = "refreshToken";

let accessToken: string | null = localStorage.getItem("accessToken");
let refreshToken: string | null = localStorage.getItem(REFRESH_STORAGE_KEY);

function decodeBase64url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (normalized.length % 4)) % 4);
  const raw = atob(normalized + padding);
  return Uint8Array.from(raw, (ch) => ch.charCodeAt(0));
}

async function signalUnknownCredential(rawId: string | undefined) {
  if (!rawId) return;
  const signalApi = (PublicKeyCredential as unknown as {
    signalUnknownCredential?: (opts: { rpId: string; credentialId: BufferSource }) => Promise<void>;
  }).signalUnknownCredential;
  if (!signalApi) return;
  try {
    await signalApi({
      rpId: window.location.hostname,
      credentialId: decodeBase64url(rawId),
    });
  } catch {
    // best-effort only
  }
}

function rememberTokens(nextAccessToken: string, nextRefreshToken: string) {
  accessToken = nextAccessToken;
  refreshToken = nextRefreshToken;
  localStorage.setItem("accessToken", nextAccessToken);
  localStorage.setItem(REFRESH_STORAGE_KEY, nextRefreshToken);
}

function clearTokens() {
  accessToken = null;
  refreshToken = null;
  localStorage.removeItem("accessToken");
  localStorage.removeItem(REFRESH_STORAGE_KEY);
}

async function refreshSession() {
  if (!refreshToken) {
    throw new Error("Session expired");
  }
  const refreshed = await jsonRequest<{
    accessToken: string;
    refreshToken: string;
  }>("/api/token/refresh", "POST", { refreshToken }, false);
  rememberTokens(refreshed.accessToken, refreshed.refreshToken);
}

async function jsonRequest<T>(url: string, method: string, body?: unknown, allowRetry = true): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }
  const res = await fetch(url, {
    method,
    credentials: "include",
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && allowRetry && refreshToken) {
    await refreshSession();
    return jsonRequest<T>(url, method, body, false);
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({} as { error?: string }));
    if (data.error) throw new Error(data.error);
    throw new Error(res.status === 401 ? "Authentication failed" : "Request failed");
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  createEnrollmentRequest(label: string) {
    return jsonRequest<{ requestId: string }>("/api/enroll/request", "POST", { label });
  },
  getEnrollmentStatus(requestId: string) {
    return jsonRequest<{
      id: string;
      label: string;
      status: string;
      enrollmentToken?: string;
      tokenExpiresAt?: string;
    }>(`/api/enroll/request/${requestId}`, "GET");
  },
  async registerWithToken(enrollmentToken: string) {
    const begin = await jsonRequest<{ sessionId: string; options: any }>(
      "/api/webauthn/register/begin",
      "POST",
      { enrollmentToken },
    );
    const optionsJSON = begin.options?.publicKey ?? begin.options;
    const attestationResponse = await startRegistration({ optionsJSON });
    await jsonRequest<void>("/api/webauthn/register/finish", "POST", {
      enrollmentToken,
      sessionId: begin.sessionId,
      attestationResponse,
    });
  },
  async login() {
    const begin = await jsonRequest<{ sessionId: string; options: any }>(
      "/api/webauthn/login/begin",
      "POST",
    );
    const optionsJSON = begin.options?.publicKey ?? begin.options;
    const assertionResponse = await startAuthentication({ optionsJSON });
    let loginData: {
      deviceLabel: string;
      accessToken: string;
      refreshToken: string;
    };
    try {
      loginData = await jsonRequest<{
        deviceLabel: string;
        accessToken: string;
        refreshToken: string;
      }>("/api/webauthn/login/finish", "POST", {
        sessionId: begin.sessionId,
        assertionResponse,
      });
    } catch (err) {
      const rawId = (assertionResponse as { rawId?: string })?.rawId;
      await signalUnknownCredential(rawId);
      throw err;
    }
    rememberTokens(loginData.accessToken, loginData.refreshToken);
    return loginData;
  },
  async refresh() {
    await refreshSession();
  },
  me() {
    return jsonRequest<{ deviceId: string; label: string }>("/api/me", "GET");
  },
  async logout() {
    const token = refreshToken;
    clearTokens();
    return jsonRequest<{ ok: boolean }>("/api/logout", "POST", { refreshToken: token }, false);
  },
  isAuthenticated() {
    return Boolean(accessToken || refreshToken);
  },
};

