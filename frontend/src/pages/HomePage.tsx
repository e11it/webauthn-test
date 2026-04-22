import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useNavigate } from "react-router-dom";

export function HomePage() {
  const [device, setDevice] = useState<{ deviceId: string; label: string } | null>(null);
  const [message, setMessage] = useState("");
  const nav = useNavigate();

  useEffect(() => {
    api.me().then(setDevice).catch((e) => setMessage((e as Error).message));
  }, []);

  const logout = async () => {
    await api.logout();
    nav("/login");
  };

  return (
    <main style={{ maxWidth: 520, margin: "40px auto", fontFamily: "sans-serif" }}>
      <h1>Authenticated</h1>
      {device && (
        <>
          <p>Label: <b>{device.label}</b></p>
          <p>Device ID: <code>{device.deviceId}</code></p>
        </>
      )}
      {message && <p>{message}</p>}
      <p>
        <a href="/app/">Open protected app</a>
      </p>
      <button onClick={logout}>Logout</button>
    </main>
  );
}

