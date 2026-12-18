// Stacked bars per minute, drawn as SVG: no chart library, so nothing more to trust.

export type Series = { key: string; label: string; fill: string };
export type Point = { label: string; values: Record<string, number> };

export function Bars({ points, series, title }: { points: Point[]; series: Series[]; title: string }) {
  const width = 720;
  const height = 180;
  const pad = { left: 36, bottom: 18, top: 6 };
  const totals = points.map((p) => series.reduce((sum, s) => sum + (p.values[s.key] ?? 0), 0));
  const top = Math.max(1, ...totals);
  const step = (width - pad.left) / Math.max(1, points.length);
  const scale = (v: number) => ((height - pad.bottom - pad.top) * v) / top;
  const summary = `${title}: ${points.length} minutes, at most ${top} requests in a minute.`;

  return (
    <figure style={{ margin: 0 }}>
      <svg className="chart" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" role="img" aria-label={summary}>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line className="grid-line" x1={pad.left} x2={width} y1={height - pad.bottom - scale(top * f)} y2={height - pad.bottom - scale(top * f)} />
            <text x={0} y={height - pad.bottom - scale(top * f) + 3}>
              {Math.round(top * f)}
            </text>
          </g>
        ))}
        {points.map((p, i) => {
          let y = height - pad.bottom;
          return (
            <g key={p.label}>
              <title>{`${p.label}: ${series.map((s) => `${s.label} ${p.values[s.key] ?? 0}`).join(", ")}`}</title>
              {series.map((s) => {
                const h = scale(p.values[s.key] ?? 0);
                y -= h;
                return <rect key={s.key} className={s.fill} x={pad.left + i * step + 1} y={y} width={Math.max(1, step - 2)} height={h} />;
              })}
              {i % Math.ceil(points.length / 6) === 0 && (
                <text x={pad.left + i * step} y={height - 4}>
                  {p.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="legend">
        {series.map((s) => (
          <span key={s.key}>
            <span className={`swatch ${s.fill}`} aria-hidden="true" />
            {s.label}
          </span>
        ))}
      </figcaption>
    </figure>
  );
}
