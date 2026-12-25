import React from 'react'
import { ShieldAlert, Radar } from 'lucide-react'

export function ScanningOverlay({ label = 'Analyzing message patterns…' }) {
  return (
    <div className="scanning-card card animate-fade-in" aria-live="polite">
      <div className="gyro" aria-hidden="true">
        <i /><i /><i />
        <Radar size={30} className="radar-icon" />
      </div>
      <h3 className="scanning-title">{label}</h3>
      <p className="scanning-subtitle">
        Running TF-IDF feature extraction, ML classification, and offline lexical URL checks.
      </p>
      <div className="scanning-bar">
        <div className="scanning-bar-fill" />
      </div>
      <div className="scanning-steps">
        <span><ShieldAlert size={13} /> Zero raw message logging</span>
        <span>•</span>
        <span>URLs never visited</span>
      </div>
    </div>
  )
}
