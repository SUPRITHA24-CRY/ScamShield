chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scamshield-analyze-selection",
    title: "Analyze with ScamShield",
    contexts: ["selection"],
  })
})

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== "scamshield-analyze-selection") return

  chrome.storage.local.set({
    pendingText: info.selectionText || "",
  })

  if (tab && typeof chrome.action.openPopup === "function") {
    chrome.action.openPopup().catch(() => {})
  }
})
