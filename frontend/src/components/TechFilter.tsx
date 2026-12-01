import { useEffect, useRef, useState } from "react";
import { animate } from "animejs";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useDebounced } from "../lib/hooks";
import { reducedMotion } from "../vfx/sakuga";
import { useToast } from "./ui";

export interface Tech {
  value: string; // "vendor:product" | "pkg:<eco>/<name>" | free text
  label: string;
}

/** Display label for a raw filter value (used when restoring from the URL). */
export const techLabel = (v: string) =>
  v.startsWith("pkg:") ? v.slice(4).split("/").reverse().join(" (") + ")" : v.replace(/^:/, "").replace(":", " ").replace(/_/g, " ");

/**
 * Multi-technology filter: chips + autocomplete over technologies seen in collected CVEs,
 * free-text terms, and one-click import of everything in the Asset Inventory.
 */
export default function TechFilter({ value, onChange, mode, onMode }: {
  value: Tech[]; onChange: (v: Tech[]) => void; mode: "any" | "all"; onMode: (m: "any" | "all") => void;
}) {
  const { can } = useAuth();
  const toast = useToast();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [sugg, setSugg] = useState<(Tech & { cves: number })[]>([]);
  const [open, setOpen] = useState(false);
  const [hi, setHi] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const chips = useRef<HTMLDivElement>(null);
  const prevLen = useRef(value.length);

  useEffect(() => {
    if (!open) return;
    api.get("/cves/technologies", { q: dq.trim(), limit: 15 }).then((r) => { setSugg(r); setHi(0); }).catch(() => setSugg([]));
  }, [dq, open]);

  useEffect(() => {
    const h = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);

  // pop-in animation for newly added chips
  useEffect(() => {
    if (value.length > prevLen.current && !reducedMotion()) {
      const els = Array.from(chips.current?.querySelectorAll(".tech-chip") ?? []).slice(prevLen.current);
      if (els.length) animate(els, { scale: [0.4, 1], opacity: [0, 1], duration: 380, ease: "outBack(2)" });
    }
    prevLen.current = value.length;
  }, [value.length]);

  const add = (items: Tech[]) => {
    const have = new Set(value.map((t) => t.value.toLowerCase()));
    const fresh = items.filter((t) => t.value.trim() && !have.has(t.value.toLowerCase()));
    if (fresh.length) onChange([...value, ...fresh].slice(0, 50));
    setQ("");
  };
  const remove = (v: string) => onChange(value.filter((t) => t.value !== v));

  const fromInventory = async () => {
    try {
      const inv: Tech[] = await api.get("/assets/technologies");
      if (!inv.length) return toast("Asset Inventory chưa có công nghệ nào", "error");
      add(inv);
      toast(`Đã thêm ${inv.length} công nghệ từ Asset Inventory`);
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setOpen(true); setHi((h) => Math.min(h + 1, sugg.length)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setHi((h) => Math.max(h - 1, 0)); }
    else if (e.key === "Enter") {
      e.preventDefault();
      // highlighted suggestion, otherwise the typed text as a free "contains" term
      if (hi > 0 && sugg[hi - 1]) add([sugg[hi - 1]]);
      else if (q.trim()) add([{ value: q.trim(), label: `“${q.trim()}”` }]);
    } else if (e.key === "Backspace" && !q && value.length) remove(value[value.length - 1].value);
    else if (e.key === "Escape") setOpen(false);
  };

  return (
    <div className="tech-filter" ref={box}>
      <div className="tech-box" ref={chips} onClick={() => box.current?.querySelector("input")?.focus()}>
        <span className="tech-icon" title="Lọc theo công nghệ">⚙</span>
        {value.map((t) => (
          <span key={t.value} className="tech-chip" title={t.value}>
            {t.label}
            <button onClick={(e) => { e.stopPropagation(); remove(t.value); }} aria-label={`Bỏ ${t.label}`}>×</button>
          </span>
        ))}
        <input value={q} placeholder={value.length ? "Thêm công nghệ…" : "Lọc theo nhiều công nghệ: gõ vendor / product / package…"}
          onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} onKeyDown={onKey} />
      </div>
      <div className="tech-actions">
        {value.length > 1 && (
          <div className="seg" title="Kết hợp các công nghệ">
            <button className={mode === "any" ? "on" : ""} onClick={() => onMode("any")}>Bất kỳ</button>
            <button className={mode === "all" ? "on" : ""} onClick={() => onMode("all")}>Tất cả</button>
          </div>
        )}
        {can("asset:read") && <button className="btn sm purple" onClick={fromInventory}>＋ Từ Asset Inventory</button>}
        {value.length > 0 && <button className="btn sm ghost" onClick={() => onChange([])}>Xoá ({value.length})</button>}
      </div>
      {open && (
        <div className="tech-menu">
          {q.trim() && (
            <div className={`tech-opt ${hi === 0 ? "hi" : ""}`} onMouseDown={(e) => { e.preventDefault(); add([{ value: q.trim(), label: `“${q.trim()}”` }]); }}>
              Chứa “<b>{q.trim()}</b>” <small>(vendor hoặc product)</small>
            </div>
          )}
          {sugg.map((s, i) => (
            <div key={s.value} className={`tech-opt ${hi === i + 1 ? "hi" : ""} ${value.some((v) => v.value === s.value) ? "picked" : ""}`}
              onMouseEnter={() => setHi(i + 1)} onMouseDown={(e) => { e.preventDefault(); add([s]); }}>
              {s.label} <small>{s.cves.toLocaleString()} CVE</small>
            </div>
          ))}
          {!sugg.length && !q.trim() && <div className="tech-opt muted">Chưa có dữ liệu công nghệ</div>}
        </div>
      )}
    </div>
  );
}
