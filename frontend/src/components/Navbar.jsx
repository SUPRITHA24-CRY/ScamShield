import React from 'react'
import { Shield, Home, ScanSearch, History, Info, Menu, X, BarChart3 } from 'lucide-react'

const NAV_ITEMS = [
  { id: 'home', label: 'Home', icon: Home },
  { id: 'analyze', label: 'Analyzer', icon: ScanSearch },
  { id: 'history', label: 'History', icon: History },
  { id: 'admin', label: 'Analytics', icon: BarChart3 },
  { id: 'about', label: 'About', icon: Info },
]

export function Navbar({ activePage, onNavigate, backendStatus, historyCount }) {
  const [menuOpen, setMenuOpen] = React.useState(false)

  const handleNav = (id) => {
    onNavigate(id)
    setMenuOpen(false)
  }

  return (
    <header className="navbar">
      <div className="navbar-inner container">
        <button className="brand" onClick={() => handleNav('home')} type="button">
          <span className="brand-icon">
            <Shield size={20} />
          </span>
          <span className="brand-text">
            ScamShield <span className="brand-accent">AI</span>
          </span>
        </button>

        <nav className={`nav-links ${menuOpen ? 'open' : ''}`} aria-label="Main navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              className={`nav-link ${activePage === id ? 'active' : ''}`}
              onClick={() => handleNav(id)}
            >
              <Icon size={16} />
              <span>{label}</span>
              {id === 'history' && historyCount > 0 && (
                <span className="nav-badge">{historyCount}</span>
              )}
            </button>
          ))}
        </nav>

        <div className="navbar-right">
          <span
            className={`status-dot-pill ${
              backendStatus === 'online'
                ? 'online'
                : backendStatus === 'offline'
                ? 'offline'
                : 'checking'
            }`}
            title={
              backendStatus === 'online'
                ? 'FastAPI Threat Engine connected (port 8001)'
                : backendStatus === 'offline'
                ? 'Backend unreachable — start FastAPI on port 8001'
                : 'Checking backend status…'
            }
          >
            <span className="status-dot" />
            <span className="status-label">
              {backendStatus === 'online'
                ? 'SOC ONLINE'
                : backendStatus === 'offline'
                ? 'OFFLINE'
                : 'SYNCING'}
            </span>
          </span>

          <button
            type="button"
            className="mobile-menu-btn"
            onClick={() => setMenuOpen((o) => !o)}
            aria-label="Toggle navigation menu"
          >
            {menuOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </div>
      </div>
    </header>
  )
}
