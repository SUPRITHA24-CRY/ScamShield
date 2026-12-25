import React from 'react'

/**
 * Safely splits `text` and highlights any detected suspicious keywords
 * using React elements (never dangerouslySetInnerHTML).
 */
export function HighlightedMessage({ text, keywords = [] }) {
  if (!text) return null
  const cleanKeywords = [...new Set(keywords.map((k) => k.trim()).filter((k) => k.length >= 2))]
  if (cleanKeywords.length === 0) {
    return <p className="highlighted-text">{text}</p>
  }

  // Sort longest first so multi-word phrases match before single words
  cleanKeywords.sort((a, b) => b.length - a.length)
  const escaped = cleanKeywords.map((kw) => kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi')
  const parts = text.split(regex)
  const lowerSet = new Set(cleanKeywords.map((k) => k.toLowerCase()))

  return (
    <p className="highlighted-text">
      {parts.map((part, idx) =>
        lowerSet.has(part.toLowerCase()) ? (
          <mark key={idx} className="kw-highlight" title="Detected suspicious keyword">
            {part}
          </mark>
        ) : (
          <React.Fragment key={idx}>{part}</React.Fragment>
        )
      )}
    </p>
  )
}
