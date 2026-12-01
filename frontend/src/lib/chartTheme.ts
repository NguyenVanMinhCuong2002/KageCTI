/**
 * Chart colours. Validated with the dataviz palette validator against the dark
 * surface #160f2e (CVD + normal-vision separation pass). Neon UI colours are
 * slightly darker here so chart fills stay inside the readable lightness band.
 */
export const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ff1f8f",
  high: "#e05a00",
  medium: "#a8b400",
  low: "#00a8b8",
};
export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

/** Fixed categorical order — never cycled; series beyond 6 fold into "Other". */
export const CATEGORICAL = ["#00a8b8", "#ff2a6d", "#b89400", "#b967ff", "#17b25d", "#e06a00"];

export const AXIS = { stroke: "#3a2a6b", tick: { fill: "#9a8fc7", fontSize: 11 } };
export const GRID = { stroke: "#2a1f52", strokeDasharray: "2 6" };
export const TOOLTIP = {
  contentStyle: { background: "#160f2e", border: "1px solid #b967ff", fontFamily: "Rajdhani", color: "#e9e4ff" },
  labelStyle: { color: "#e9e4ff", fontWeight: 700 },
  itemStyle: { color: "#e9e4ff" },
  cursor: { fill: "rgba(185,103,255,0.08)", stroke: "#b967ff" },
};
