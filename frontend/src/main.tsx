import { StrictMode, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import "./styles.css";
import Layout from "./components/Layout";
import { Loading, Modal, ToastProvider, useToast } from "./components/ui";
import { api } from "./lib/api";
import { AuthProvider, useAuth } from "./lib/auth";
import Assets from "./pages/Assets";
import Audit from "./pages/Audit";
import Dashboard from "./pages/Dashboard";
import Login from "./pages/Login";
import Settings from "./pages/Settings";
import Vuln from "./pages/Vuln";

function Guard({ perm, children }: { perm?: string; children: ReactNode }) {
  const { user, loading, can } = useAuth();
  if (loading) return <Loading />;
  if (!user) return <Navigate to="/login" replace />;
  if (perm && !can(perm)) return <div className="empty">Bạn không có quyền truy cập trang này ({perm}).</div>;
  return (
    <>
      {!perm && user.must_change_password && <ForcePasswordChange />}
      {children}
    </>
  );
}

function ForcePasswordChange() {
  const { refresh } = useAuth();
  const toast = useToast();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const save = async () => {
    try {
      await api.post("/auth/change-password", { current_password: cur, new_password: next });
      toast("Đã đổi mật khẩu");
      refresh();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <Modal title="Đổi mật khẩu lần đầu" onClose={() => {}}>
      <p className="muted">Tài khoản đang dùng mật khẩu khởi tạo. Vui lòng đặt mật khẩu mới (≥10 ký tự, có chữ hoa, chữ thường, số).</p>
      <label className="field">Mật khẩu hiện tại<input type="password" value={cur} onChange={(e) => setCur(e.target.value)} /></label>
      <label className="field mt">Mật khẩu mới<input type="password" value={next} onChange={(e) => setNext(e.target.value)} /></label>
      <button className="btn pink mt" onClick={save}>Lưu</button>
    </Modal>
  );
}

function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Guard><Layout /></Guard>}>
        <Route index element={<Guard perm="dashboard:read"><Dashboard /></Guard>} />
        <Route path="vuln" element={<Guard perm="cve:read"><Vuln /></Guard>} />
        <Route path="assets" element={<Guard perm="asset:read"><Assets /></Guard>} />
        <Route path="audit" element={<Guard perm="audit:read"><Audit /></Guard>} />
        <Route path="settings" element={<Guard perm="settings:read"><Settings /></Guard>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <App />
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
