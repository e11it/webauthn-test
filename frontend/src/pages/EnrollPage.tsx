import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";

const STORAGE_KEY = "pendingEnrollmentRequestId";

export function EnrollPage() {
  const [label, setLabel] = useState("");
  const [requestId, setRequestId] = useState<string | null>(() => localStorage.getItem(STORAGE_KEY));
  const [status, setStatus] = useState<string>("idle");
  const [message, setMessage] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const tokenCapturedRef = useRef(false);

  useEffect(() => {
    if (!requestId) return;
    let cancelled = false;
    tokenCapturedRef.current = false;
    setPendingToken(null);
    const poll = async () => {
      try {
        const data = await api.getEnrollmentStatus(requestId);
        if (cancelled) return;
        setStatus(data.status);
        if (data.status === "approved") {
          if (data.enrollmentToken && !tokenCapturedRef.current) {
            tokenCapturedRef.current = true;
            setPendingToken(data.enrollmentToken);
            setMessage("Approved. Click \"Complete with Touch ID\" to finish.");
          } else if (!tokenCapturedRef.current) {
            setMessage("Approved, but the enrollment token was already shown to another tab. Press \"Start over\" and create a new request.");
          }
        } else if (data.status === "rejected") {
          setMessage("Request rejected by admin.");
        } else if (data.status === "completed") {
          setMessage("Device already registered. You can sign in.");
          localStorage.removeItem(STORAGE_KEY);
        } else {
          setMessage(`Waiting for approval (status: ${data.status})...`);
        }
      } catch (e) {
        if (!cancelled) setMessage((e as Error).message);
      }
    };
    void poll();
    const timer = setInterval(() => {
      if (tokenCapturedRef.current) return;
      void poll();
    }, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [requestId]);

  const hasPending = useMemo(() => Boolean(requestId), [requestId]);

  const submit = async () => {
    if (!label.trim()) return;
    setBusy(true);
    try {
      const data = await api.createEnrollmentRequest(label.trim());
      localStorage.setItem(STORAGE_KEY, data.requestId);
      setRequestId(data.requestId);
      setStatus("pending");
      setMessage("Request created. Waiting for admin approval...");
    } catch (e) {
      setMessage((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const completeRegistration = async () => {
    if (!pendingToken) return;
    setBusy(true);
    setMessage("Opening Touch ID prompt...");
    try {
      await api.registerWithToken(pendingToken);
      setStatus("completed");
      setMessage("Device registered. You can sign in now.");
      localStorage.removeItem(STORAGE_KEY);
      setRequestId(null);
      setPendingToken(null);
    } catch (e) {
      setMessage(`Registration failed: ${(e as Error).message}. Press "Start over" to retry.`);
    } finally {
      setBusy(false);
    }
  };

  const reset = () => {
    localStorage.removeItem(STORAGE_KEY);
    setRequestId(null);
    setStatus("idle");
    setMessage("");
    setPendingToken(null);
    tokenCapturedRef.current = false;
  };

  return (
    <main style={{ maxWidth: 520, margin: "40px auto", fontFamily: "sans-serif" }}>
      <h1>Register Tablet</h1>
      <p>Request admin approval first, then complete WebAuthn enrollment.</p>
      {!hasPending && (
        <>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Device label (e.g. Reception iPad)"
            style={{ width: "100%", marginBottom: 12, padding: 8 }}
          />
          <button onClick={submit} disabled={busy}>
            Register this tablet
          </button>
        </>
      )}
      {hasPending && (
        <>
          <p>Pending request ID: <code>{requestId}</code></p>
          {pendingToken && status !== "completed" && (
            <button
              onClick={completeRegistration}
              disabled={busy}
              style={{ padding: "10px 16px", fontWeight: 600 }}
            >
              Complete with Touch ID
            </button>
          )}
          <p>
            <button onClick={reset} disabled={busy}>Start over</button>
          </p>
        </>
      )}
      {message && <p>{message}</p>}
    </main>
  );
}
