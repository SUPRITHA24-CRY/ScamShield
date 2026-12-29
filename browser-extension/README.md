# ScamShield Browser Extension

A Chrome/Edge Manifest V3 extension for analyzing selected text or URLs.

## Load locally

1. Start the ScamShield backend on `http://127.0.0.1:8001`.
2. Open `chrome://extensions` or `edge://extensions`.
3. Enable **Developer mode**.
4. Click **Load unpacked** and select this `browser-extension` folder.
5. Open the extension popup and paste text, or right-click selected text and choose **Analyze with ScamShield**.

The extension calls the local ScamShield API only. It does not open or fetch analyzed URLs.
