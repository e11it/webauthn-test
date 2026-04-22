import { useState } from "react";
import { api } from "../lib/api";
import { useNavigate } from "react-router-dom";

export function LoginPage() {
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const nav = useNavigate();

  const signIn = async () => {
    setBusy(true);
    try {
      const data = await api.login();
      setMessage(`Signed in as ${data.deviceLabel}`);
      nav("/home");
    } catch {
      setMessage("Sign-in failed. Please try again or re-enroll this device.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main style={{ maxWidth: 520, margin: "40px auto", fontFamily: "sans-serif" }}>
      <h1>Sign in</h1>
      <button onClick={signIn} disabled={busy}>Sign in with passkey</button>
      {message && <p>{message}</p>}
    </main>
  );
}

