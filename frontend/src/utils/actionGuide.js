export function getActionGuide(result, originalInput = '', mode = 'message') {
  const category = (result?.primary_category || '').toLowerCase()
  const classification = (result?.classification || '').toLowerCase()
  const riskScore = Number(result?.risk_score ?? 0)
  const isThreat =
    classification === 'scam' ||
    classification === 'high risk' ||
    classification === 'suspicious' ||
    riskScore >= 35

  const timestamp = new Date().toLocaleString()
  const excerpt = (originalInput || '')
    .replace(/\b\d{4,8}\b/g, (m) => (m.length === 6 ? '[REDACTED-OTP]' : m))
    .slice(0, 320)

  const summaryLines = [
    'ScamShield AI Incident Summary',
    `Date: ${timestamp}`,
    `Scan Type: ${mode === 'url' ? 'URL Inspection' : mode === 'qr' ? 'QR Code Inspection' : 'Message Inspection'}`,
    `Verdict: ${result?.classification || 'Unknown'} (Risk Score: ${riskScore}/100)`,
    result?.primary_category && result.primary_category !== 'None detected'
      ? `Category: ${result.primary_category}`
      : null,
    result?.suspicious_keywords?.length
      ? `Flagged Keywords: ${result.suspicious_keywords.slice(0, 8).join(', ')}`
      : null,
    excerpt ? `Excerpt (review before sending): "${excerpt}${originalInput.length > 320 ? '…' : ''}"` : null,
    'Attachments to add: Original screenshot, sender number/ID, transaction UTR/reference ID (do NOT share OTP/PIN).',
  ].filter(Boolean)

  const complaintSummary = summaryLines.join('\n')

  if (!isThreat) {
    return {
      isThreat: false,
      urgency: 'low',
      title: 'Stay Cautious — Quick Verification Checklist',
      subtitle: 'No major red flags were found, but a low risk score is not a guarantee.',
      actions: [
        {
          label: 'Report Suspicious Call/SMS (Chakshu)',
          href: 'https://sancharsaathi.gov.in/sfc/',
          kind: 'link',
          detail: 'If this still feels off, report it on DoT’s Sanchar Saathi Chakshu portal.',
        },
      ],
      steps: [
        'Double-check the sender’s number, email address, or official app notifications before acting.',
        'Never share OTPs, UPI PINs, passwords, or CVVs with anyone.',
        'If a link asks you to log in, close it and navigate to the official website manually.',
      ],
      complaintSummary,
    }
  }

  if (category.includes('upi') || category.includes('banking') || category.includes('otp')) {
    return {
      isThreat: true,
      urgency: 'critical',
      title: 'Immediate Recovery Steps — Financial / OTP Fraud',
      subtitle: 'Act fast if you shared details, scanned a QR code, or approved a payment.',
      actions: [
        {
          label: 'Call 1930 (Cyber Crime Helpline)',
          href: 'tel:1930',
          kind: 'tel',
          detail: 'India National Cyber Crime Helpline — report immediately to freeze stolen funds.',
        },
        {
          label: 'Report on cybercrime.gov.in',
          href: 'https://cybercrime.gov.in',
          kind: 'link',
          detail: 'File an official online complaint with screenshots and UTR/reference numbers.',
        },
        {
          label: 'Report on Sanchar Saathi (Chakshu)',
          href: 'https://sancharsaathi.gov.in/sfc/',
          kind: 'link',
          detail: 'Flag the fraud phone number, SMS, or WhatsApp sender to telecom authorities.',
        },
      ],
      steps: [
        'If money was debited, call 1930 immediately and contact your bank’s official fraud helpline to freeze your account/card.',
        'Disable UPI / international transactions temporarily and change your netbanking & email passwords from a safe device.',
        'Do NOT scan any "refund" QR codes or install remote-access apps (AnyDesk, TeamViewer, QuickSupport).',
        'Save screenshots, sender details, and the 12-digit UTR number for your complaint.',
      ],
      complaintSummary,
    }
  }

  if (category.includes('phishing') || mode === 'url') {
    return {
      isThreat: true,
      urgency: 'high',
      title: 'Next Steps — Phishing / Malicious Link',
      subtitle: 'Protect your accounts if you opened the link or entered credentials.',
      actions: [
        {
          label: 'Report Phishing (Google Safe Browsing)',
          href: 'https://safebrowsing.google.com/safebrowsing/report_phish/',
          kind: 'link',
          detail: 'Help warn others by submitting the suspicious URL.',
        },
        {
          label: 'Report on cybercrime.gov.in',
          href: 'https://cybercrime.gov.in',
          kind: 'link',
          detail: 'File a report if any personal or financial info was exposed.',
        },
        {
          label: 'Call 1930 if money was lost',
          href: 'tel:1930',
          kind: 'tel',
          detail: 'Immediate financial fraud reporting helpline (India).',
        },
      ],
      steps: [
        'Do not open the link, download any APK/file, or enter login credentials.',
        'If you already entered a password, change it immediately on the real site and turn on 2-Factor Authentication (2FA).',
        'Log out of all active sessions on affected accounts and check for unfamiliar devices.',
        'Block and report the sender in WhatsApp, SMS, or your email client.',
      ],
      complaintSummary,
    }
  }

  if (category.includes('job') || category.includes('investment') || category.includes('lottery')) {
    return {
      isThreat: true,
      urgency: 'high',
      title: `Next Steps — ${result?.primary_category || 'Financial'} Scam`,
      subtitle: 'Scammers often start with small "tasks" or "fees" before demanding larger sums.',
      actions: [
        {
          label: 'Call 1930 (If Money Sent)',
          href: 'tel:1930',
          kind: 'tel',
          detail: 'Report bank/UPI transfers immediately to improve recovery chances.',
        },
        {
          label: 'File Complaint at cybercrime.gov.in',
          href: 'https://cybercrime.gov.in',
          kind: 'link',
          detail: 'Attach chat exports, Telegram/WhatsApp handles, and payment receipts.',
        },
        {
          label: 'Flag Sender on Chakshu',
          href: 'https://sancharsaathi.gov.in/sfc/',
          kind: 'link',
          detail: 'Report fraudulent recruitment, lottery, or investment numbers.',
        },
      ],
      steps: [
        'Stop all communication and never pay "registration", "task unlock", or "tax/withdrawal" fees.',
        'Do not share Aadhaar, PAN, bank passbook photos, or selfies with unverified recruiters or trading groups.',
        'Export the chat and save all UPI IDs, wallet addresses, and group invite links before blocking.',
        'If you paid any amount, report immediately with your bank and on cybercrime.gov.in.',
      ],
      complaintSummary,
    }
  }

  return {
    isThreat: true,
    urgency: riskScore >= 65 ? 'high' : 'medium',
    title: 'Recommended Action Plan',
    subtitle: 'Block the sender, preserve evidence, and report the attempt.',
    actions: [
      {
        label: 'Report on cybercrime.gov.in',
        href: 'https://cybercrime.gov.in',
        kind: 'link',
        detail: 'Submit suspicious messages or delivery/impersonation scams online.',
      },
      {
        label: 'Call 1930 (Financial Fraud)',
        href: 'tel:1930',
        kind: 'tel',
        detail: 'Call right away if you made any payment or shared banking details.',
      },
      {
        label: 'Flag Sender on Chakshu',
        href: 'https://sancharsaathi.gov.in/sfc/',
        kind: 'link',
        detail: 'Report the SMS/WhatsApp number to telecom authorities.',
      },
    ],
    steps: [
      'Do not click links, call back numbers in the message, or share personal details.',
      'Verify any delivery, bank, or account alert directly through the official website or app.',
      'Take a screenshot of the message and block the sender.',
      'Copy the incident summary below if you need to file a complaint.',
    ],
    complaintSummary,
  }
}
