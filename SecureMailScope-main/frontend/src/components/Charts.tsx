"use client";

import {
  Bar,
  BarChart,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { SEVERITY_COLOR } from "@/lib/format";
import type { CountEntry, Severity } from "@/lib/types";

const NEUTRAL_PALETTE = [
  "#1d4e89",
  "#2e86ab",
  "#5d6d7e",
  "#b7950b",
  "#d35400",
  "#7d3c98",
  "#1e8449",
  "#c0392b",
];


function DataTable({ title, data }: { title: string; data: CountEntry[] }) {
  return (
    <table className="visually-hidden">
      <caption>{title}</caption>
      <thead>
        <tr>
          <th scope="col">Value</th>
          <th scope="col">Count</th>
        </tr>
      </thead>
      <tbody>
        {data.map((entry) => (
          <tr key={entry.key}>
            <td>{entry.key}</td>
            <td>{entry.count}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function SeverityChart({ data }: { data: CountEntry[] }) {
  const rows = data.filter((entry) => entry.count > 0);
  if (rows.length === 0) {
    return <p className="muted small">No findings to chart.</p>;
  }
  return (
    <figure style={{ margin: 0 }}>
      <div className="chart-wrap" role="img" aria-label="Findings by severity">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} layout="vertical" margin={{ left: 8, right: 16 }}>
            <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
            <YAxis
              type="category"
              dataKey="key"
              width={72}
              tick={{ fontSize: 11 }}
              tickLine={false}
            />
            <Tooltip cursor={{ fillOpacity: 0.1 }} />
            <Bar dataKey="count" name="Findings" isAnimationActive={false}>
              {rows.map((entry) => (
                <Cell
                  key={entry.key}
                  fill={SEVERITY_COLOR[entry.key as Severity] ?? "#5d6d7e"}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <DataTable title="Findings by severity" data={rows} />
    </figure>
  );
}

export function DistributionChart({
  title,
  data,
  variant = "bar",
}: {
  title: string;
  data: CountEntry[];
  variant?: "bar" | "pie";
}) {
  const rows = data.filter((entry) => entry.count > 0).slice(0, 8);
  if (rows.length === 0) {
    return <p className="muted small">Nothing observed for {title.toLowerCase()}.</p>;
  }
  return (
    <figure style={{ margin: 0 }}>
      <div className="chart-wrap" role="img" aria-label={title}>
        <ResponsiveContainer width="100%" height="100%">
          {variant === "pie" ? (
            <PieChart>
              <Pie
                data={rows}
                dataKey="count"
                nameKey="key"
                outerRadius="72%"
                isAnimationActive={false}
                label={false}
              >
                {rows.map((entry, index) => (
                  <Cell
                    key={entry.key}
                    fill={NEUTRAL_PALETTE[index % NEUTRAL_PALETTE.length]}
                  />
                ))}
              </Pie>
              <Legend wrapperStyle={{ fontSize: 11 }} />
              <Tooltip />
            </PieChart>
          ) : (
            <BarChart data={rows} margin={{ left: 0, right: 8, bottom: 4 }}>
              <XAxis
                dataKey="key"
                tick={{ fontSize: 10 }}
                interval={0}
                angle={-20}
                textAnchor="end"
                height={58}
              />
              <YAxis allowDecimals={false} width={30} tick={{ fontSize: 11 }} />
              <Tooltip cursor={{ fillOpacity: 0.1 }} />
              <Bar dataKey="count" name="Sessions" isAnimationActive={false}>
                {rows.map((entry, index) => (
                  <Cell
                    key={entry.key}
                    fill={NEUTRAL_PALETTE[index % NEUTRAL_PALETTE.length]}
                  />
                ))}
              </Bar>
            </BarChart>
          )}
        </ResponsiveContainer>
      </div>
      <DataTable title={title} data={rows} />
    </figure>
  );
}
