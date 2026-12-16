import type { ECharts } from './echartsRuntime'

export function observeDashboardChartSize(host: HTMLElement, chart: ECharts) {
  const observer = new ResizeObserver(() => {
    // Both plot hosts have no padding, matching the size ECharts reads on init.
    if (chart.getWidth() !== host.clientWidth || chart.getHeight() !== host.clientHeight) chart.resize()
  })
  observer.observe(host)
  return observer
}
