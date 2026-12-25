import React, { useEffect, useState } from 'react'

export function RiskGauge({ score = 0, riskLevel = 'Low' }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0))
  const [shown, setShown] = useState(0)

  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setShown(clamped)
      return
    }
    let frame
    let start
    const step = (t) => {
      start ??= t
      const p = Math.min(1, (t - start) / 1200)
      setShown(Math.round(clamped * (1 - (1 - p) ** 3)))
      if (p < 1) frame = requestAnimationFrame(step)
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [clamped])

  const radius = 64
  const circumference = 2 * Math.PI * radius
  const strokeDashoffset = circumference - (shown / 100) * circumference

  const tone =
    riskLevel === 'High'
      ? 'danger'
      : riskLevel === 'Medium'
        ? 'warning'
        : riskLevel === 'Unknown'
          ? 'warning'
          : 'safe'

  const colorMap = {
    danger: '#f43f5e',
    warning: '#f59e0b',
    safe: '#10b981',
  }

  const strokeColor = colorMap[tone]

  return (
    <div className="risk-gauge-wrapper" role="img" aria-label={`Risk score ${clamped} out of 100`}>
      <svg className="risk-gauge-svg" viewBox="0 0 160 160">
        <defs>
          <filter id={`glow-${tone}`} x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="4" result="coloredBlur" />
            <feMerge>
              <feMergeNode in="coloredBlur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        <circle
          className="risk-gauge-track"
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          strokeWidth="12"
        />
        <circle
          className="risk-gauge-fill"
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          filter={`url(#glow-${tone})`}
          transform="rotate(-90 80 80)"
        />
      </svg>
      <div className="risk-gauge-center">
        <span className={`risk-gauge-value text-${tone}`}>{shown}</span>
        <span className="risk-gauge-sub">/ 100</span>
        <span className={`risk-level-pill pill-${tone}`}>{riskLevel} Risk</span>
      </div>
    </div>
  )
}
