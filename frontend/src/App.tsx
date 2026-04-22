import { Link, Navigate, Route, Routes } from "react-router-dom";
import { EnrollPage } from "./pages/EnrollPage";
import { LoginPage } from "./pages/LoginPage";
import { HomePage } from "./pages/HomePage";

export default function App() {
  return (
    <>
      <nav style={{ display: "flex", gap: 12, padding: 12, fontFamily: "sans-serif" }}>
        <Link to="/">Enroll</Link>
        <Link to="/login">Login</Link>
        <Link to="/home">Home</Link>
        <a href="/app/">Protected app</a>
      </nav>
      <Routes>
        <Route path="/" element={<EnrollPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/home" element={<HomePage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}

