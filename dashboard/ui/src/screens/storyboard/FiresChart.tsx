import { BarElement, CategoryScale, Chart as ChartJS, LinearScale, Tooltip } from 'chart.js';
import { useMemo } from 'react';
import { Bar } from 'react-chartjs-2';
import type { EventsResponse } from '../../api/types';
import { readCssVar } from '../../lib/theme';
import { useTheme } from '../../lib/ThemeProvider';
import { bucketLabels } from './storyLogic';

ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip);

/** Technique fires per 5 minutes over the last hour. */
export function FiresChart({ data }: { data: EventsResponse | undefined }) {
  const { theme } = useTheme();
  const chart = useMemo(() => {
    void theme;
    const accent = readCssVar('--accent');
    const muted = readCssVar('--muted2');
    const line = readCssVar('--line');
    const totals = data?.totals ?? Array<number>(12).fill(0);
    return {
      data: {
        labels: bucketLabels(totals.length, data?.bucket_seconds ?? 300),
        datasets: [{ label: 'Fires', data: totals, backgroundColor: accent, borderRadius: 3, maxBarThickness: 28 }],
      },
      options: {
        animation: false as const,
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c: { parsed: { y: number | null } }) => `${c.parsed.y ?? 0} fired` } },
        },
        scales: {
          x: { ticks: { color: muted, maxRotation: 0, autoSkip: true, maxTicksLimit: 6 }, grid: { display: false }, border: { color: line } },
          y: { beginAtZero: true, ticks: { color: muted, maxTicksLimit: 4, precision: 0 }, grid: { color: line }, border: { display: false } },
        },
      },
    };
  }, [data, theme]);
  return (
    <div className="chart-box chart-short" role="img" aria-label="Technique fires per 5 minutes over the last hour">
      <Bar data={chart.data} options={chart.options} />
    </div>
  );
}
