import {
  CategoryScale, Chart as ChartJS, Filler, LinearScale, LineElement, PointElement, Tooltip,
} from 'chart.js';
import { useMemo } from 'react';
import { Line } from 'react-chartjs-2';
import { formatRate } from '../lib/format';
import { readCssVar } from '../lib/theme';
import { useTheme } from '../lib/ThemeProvider';
import type { Sample } from '../live/LiveProvider';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Filler, Tooltip);

/** Events per second across all sources, for the last few minutes. */
export function RateChart({ history }: { history: Sample[] }) {
  const { theme } = useTheme();

  const { data, options } = useMemo(() => {
    void theme; // colours come from the theme's CSS variables
    const accent = readCssVar('--accent');
    const muted = readCssVar('--muted2');
    const line = readCssVar('--line');
    const now = history.length ? history[history.length - 1].t : Date.now();
    return {
      data: {
        labels: history.map((s) => `-${Math.round((now - s.t) / 1000)}s`),
        datasets: [
          {
            label: 'Events per second',
            data: history.map((s) => s.rate),
            borderColor: accent,
            backgroundColor: `${accent}26`,
            fill: true,
            borderWidth: 2,
            pointRadius: 0,
            tension: 0.25,
          },
        ],
      },
      options: {
        animation: false as const,
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index' as const, intersect: false },
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c: { parsed: { y: number | null } }) => `${formatRate(c.parsed.y ?? 0)} events/s` } },
        },
        scales: {
          x: { ticks: { color: muted, maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false }, border: { color: line } },
          y: { beginAtZero: true, ticks: { color: muted, maxTicksLimit: 5 }, grid: { color: line }, border: { display: false } },
        },
      },
    };
  }, [history, theme]);

  return (
    <div className="chart-box" role="img" aria-label="Events per second over the last few minutes">
      <Line data={data} options={options} />
    </div>
  );
}
