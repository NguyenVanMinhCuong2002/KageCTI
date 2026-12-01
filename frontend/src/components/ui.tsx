import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { animate } from "animejs";
import { reducedMotion, shake } from "../vfx/sakuga";

export function Sev({ s }: { s?: string | null }) {
  const v = (s || "UNKNOWN").toUpperCase();
  return <span className={`badge sev-${v}`}>{v}</span>;
}

export function Level({ l }: { l?: string | null }) {
  return l ? <span className={`badge lvl-${l}`}>{l}</span> : <span className="muted">—</span>;
}

export const STATUS_LABEL: Record<string, string> = {
  new: "New", enrichment: "Enrichment", pending_review: "Pending Review", affected: "Affected",
  not_affected: "Not Affected", remediation: "Remediation", verification: "Verification", closed: "Closed",
};

export function Status({ s }: { s?: string | null }) {
  return <span className={`badge st-${s}`}>{STATUS_LABEL[s ?? ""] ?? s ?? "—"}</span>;
}

export function PatchBadge({ s }: { s?: string | null }) {
  const map: Record<string, [string, string]> = {
    verified: ["ok", "Patch ✓"], ai_validated: ["ai", "AI ✓ patch"], ai_unverified: ["warn", "AI patch ?"], none: ["muted", "No patch"],
  };
  const [cls, label] = map[s ?? "none"] ?? map.none;
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!reducedMotion()) animate(ref.current!, { scale: [0.85, 1], opacity: [0, 1], rotate: [-2, 0], duration: 380, ease: "outBack(1.6)" });
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  return (
    <div className="overlay center" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} className="modal" style={wide ? { width: "min(900px,94vw)" } : undefined} role="dialog" aria-label={title}>
        <button className="close-x" onClick={onClose} aria-label="Close">×</button>
        <h2>{title}</h2>
        <div className="mt">{children}</div>
      </div>
    </div>
  );
}

export function Drawer({ onClose, children }: { onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!reducedMotion())
      animate(ref.current!, { translateX: ["100%", "0%"], skewX: [-6, 0], duration: 480, ease: "outExpo" });
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} className="drawer">
        <button className="close-x" onClick={onClose} aria-label="Close">×</button>
        {children}
      </div>
    </div>
  );
}

export function Pager({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <div className="pager">
      <span>{total.toLocaleString()} records · page {page}/{pages}</span>
      <div className="btn-row">
        <button className="btn sm ghost" disabled={page <= 1} onClick={() => onPage(1)}>«</button>
        <button className="btn sm ghost" disabled={page <= 1} onClick={() => onPage(page - 1)}>‹ Prev</button>
        <button className="btn sm ghost" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next ›</button>
        <button className="btn sm ghost" disabled={page >= pages} onClick={() => onPage(pages)}>»</button>
      </div>
    </div>
  );
}

export function Chips<T extends string>({ options, value, onChange, labels }: {
  options: T[]; value: T[]; onChange: (v: T[]) => void; labels?: Record<string, string>;
}) {
  return (
    <>
      {options.map((o) => (
        <button key={o} className={`chip ${value.includes(o) ? "on" : ""}`}
          onClick={() => onChange(value.includes(o) ? value.filter((x) => x !== o) : [...value, o])}>
          {labels?.[o] ?? o}
        </button>
      ))}
    </>
  );
}

export function SortTh({ k, label, sort, order, onSort }: { k: string; label: string; sort: string; order: string; onSort: (k: string) => void }) {
  return (
    <th className="sortable" onClick={() => onSort(k)}>
      {label} {sort === k ? (order === "desc" ? "▼" : "▲") : ""}
    </th>
  );
}

export function Loading() {
  return <div className="empty"><span className="spinner" /></div>;
}

// ---------- Toasts ----------
type Toast = { id: number; msg: string; kind: "ok" | "error" };
const ToastCtx = createContext<(msg: string, kind?: "ok" | "error") => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((msg: string, kind: "ok" | "error" = "ok") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, msg, kind }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 4500);
    if (kind === "error") shake(document.querySelector(".content"), 6);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toast-host">
        {items.map((t) => (
          <ToastItem key={t.id} t={t} />
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

function ToastItem({ t }: { t: Toast }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!reducedMotion()) animate(ref.current!, { translateX: [120, 0], opacity: [0, 1], skewX: [-20, 0], duration: 420, ease: "outExpo" });
  }, []);
  return <div ref={ref} className={`toast ${t.kind}`}>{t.msg}</div>;
}

export const useToast = () => useContext(ToastCtx);
