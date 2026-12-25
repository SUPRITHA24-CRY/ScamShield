import React, { useRef } from 'react'
import { ShieldCheck } from 'lucide-react'

const BUBBLES = ['Share your OTP', 'You won a prize!', 'KYC expires today', 'Lunch at 1?']

export function Shield3D() {
  const ref = useRef(null)
  const tilt = (x, y) => {
    ref.current.style.setProperty('--rx', `${-y * 30}deg`)
    ref.current.style.setProperty('--ry', `${x * 40}deg`)
  }
  const move = (e) => {
    const r = e.currentTarget.getBoundingClientRect()
    tilt((e.clientX - r.left) / r.width - 0.5, (e.clientY - r.top) / r.height - 0.5)
  }

  return (
    <div className="scene3d" onPointerMove={move} onPointerLeave={() => tilt(0, 0)} aria-hidden="true">
      <div className="stage3d" ref={ref}>
        <div className="ring3d" />
        <div className="ring3d ring-b" />
        <div className="ring3d ring-c" />
        <div className="shield-core" />
        {Array.from({ length: 10 }, (_, i) => (
          <span key={i} className="data-particle" style={{ '--particle': i }} />
        ))}
        {[0, 1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="shield-layer" style={{ transform: `translateZ(${i * 5 - 15}px)` }} />
        ))}
        <ShieldCheck className="shield-mark" size={58} />
        <div className="orbit3d">
          {BUBBLES.map((text, i) => (
            <span key={text} className={i === 3 ? 'bubble safe' : 'bubble'} style={{ '--i': i }}>
              {text}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}
