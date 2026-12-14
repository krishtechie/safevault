// Runs only to lock the extension. The unlocked vault key lives in chrome.storage.session, which is held in memory,
// is never written to disk, is readable only by this extension's own pages, and is emptied when the browser closes.
// The popup sets an alarm each time it is used; when the alarm fires without further use, the key is thrown away.
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'lock') chrome.storage.session.clear();
});
// A new browser start, an update or a reload always begins locked.
chrome.runtime.onStartup.addListener(() => chrome.storage.session.clear());
chrome.runtime.onInstalled.addListener(() => chrome.storage.session.clear());
