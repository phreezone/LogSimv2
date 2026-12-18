import { useQuery } from '@tanstack/react-query';
import {
  CategoryScale, Chart as ChartJS, Legend, LinearScale, LineElement, PointElement, Tooltip,
  type ChartDataset, type ChartOptions, type TooltipItem,
} from 'chart.js';
import { useMemo, useRef } from 'react';
import { Line } from 'react-chartjs-2';
import { api } from '../api/client';
import { formatRate } from '../lib/format';
import { readCssVar } from '../lib/theme';
import { useTheme } from '../lib/ThemeProvider';
import { bucketLabels, buildChart, SERIES_DARK, SERIES_LIGHT, type ChartModel } from './chartLogic';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Legend, Tooltip);

/**
 * Events per second for the last 2 minutes: one line per source that is sending, a
 * dashed line for all sources together (hidden until clicked in the legend), and a dot
 * wherever a source sent a threat. Click a name in the legend to hide or show its line.
 */
export function RateChart() {
  const { theme } = useTheme();
  const timeline = useQuery({ queryKey: ['timeline'], queryFn: api.timeline, refetchInterval: 2_000 });
  const slotsRef = useRef<Map<string, number>>(new Map());

  const model = useMemo<ChartModel | null>(() => {
    if (!timeline.data) return null;
    const m = buildChart(timeline.data, slotsRef.current);
    slotsRef.current = m.slots;
    return m;
  }, [timeline.data]);

  const chart = useMemo(() => {
    if (!model) return null;
    void theme; // colours come from the theme
    const palette = theme === 'dark' ? SERIES_DARK : SERIES_LIGHT;
    const text = readCssVar('--text');
    const muted = readCssVar('--muted');
    const muted2 = readCssVar('--muted2');
    const line = readCssVar('--line');
    const surf = readCssVar('--surf');
    const danger = readCssVar('--danger');

    const datasets: ChartDataset<'line', number[]>[] = model.series.map((s) => {
      const colour = s.slot === null ? muted2 : palette[s.slot];
      return {
        label: s.name,
        data: s.rate,
        borderColor: colour,
        backgroundColor: colour,
        borderWidth: 2,
        tension: 0.25,
        fill: false,
        pointRadius: s.threats.map((t) => (t > 0 ? 4 : 0)),
        pointHoverRadius: s.threats.map((t) => (t > 0 ? 6 : 3)),
        pointBackgroundColor: s.threats.map((t) => (t > 0 ? danger : colour)),
        pointBorderColor: surf,
        pointBorderWidth: 2,
        pointStyle: 'circle' as const,
      };
    });
    if (model.series.length > 1) {
      datasets.push({
        label: 'All sources',
        data: model.total,
        // Off at first so it doesn't flatten the per-source lines; click it in the legend.
        hidden: true,
        borderColor: muted,
        backgroundColor: muted,
        borderWidth: 1.5,
        tension: 0.25,
        fill: false,
        pointRadius: model.total.map(() => 0),
        pointHoverRadius: model.total.map(() => 3),
        pointBackgroundColor: model.total.map(() => muted),
        pointBorderColor: surf,
        pointBorderWidth: 2,
        pointStyle: 'circle' as const,
        borderDash: [5, 4],
      });
    }

    const options: ChartOptions<'line'> = {
      animation: false,
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: {
          display: model.series.length > 1,
          position: 'bottom',
          labels: { color: text, boxWidth: 14, boxHeight: 3, padding: 14 },
        },
        tooltip: {
          itemSort: (a, b) => (b.parsed.y ?? 0) - (a.parsed.y ?? 0),
          callbacks: {
            // The source's own colour, not the red threat dot at that moment.
            labelColor: (c: TooltipItem<'line'>) => {
              const colour = String(c.dataset.borderColor);
              return { borderColor: colour, backgroundColor: colour };
            },
            label: (c: TooltipItem<'line'>) => `${c.dataset.label}: ${formatRate(c.parsed.y ?? 0)}/s`,
            afterLabel: (c: TooltipItem<'line'>) => {
              const s = model.series[c.datasetIndex];
              const names = s?.threatNames[c.dataIndex] ?? [];
              return names.length ? `  threats: ${names.join(', ')}` : '';
            },
          },
        },
      },
      scales: {
        x: { ticks: { color: muted2, maxTicksLimit: 7, maxRotation: 0 }, grid: { display: false }, border: { color: line } },
        y: {
          beginAtZero: true,
          title: { display: true, text: 'events/s', color: muted2 },
          ticks: { color: muted2, maxTicksLimit: 5 },
          grid: { color: line },
          border: { display: false },
        },
      },
    };
    return { data: { labels: bucketLabels(model.buckets), datasets }, options };
  }, [model, theme]);

  if (timeline.isError) return <p className="error-text small">Could not load the timeline: {timeline.error.message}</p>;
  if (!model || !chart) return <div className="chart-box" aria-busy="true" />;
  if (model.series.length === 0) {
    return <p className="muted chart-empty">Nothing has been sent in the last 2 minutes.</p>;
  }
  const summary = model.series.map((s) => `${s.name} ${formatRate(s.rate[s.rate.length - 1] ?? 0)}/s`).join(', ');
  return (
    <div className="chart-box chart-box-tall" role="img" aria-label={`Events per second by source, last 2 minutes. Now: ${summary}.`}>
      <Line data={chart.data} options={chart.options} />
    </div>
  );
}
