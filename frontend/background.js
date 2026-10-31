// Opens the console in a new tab when the toolbar icon is clicked.
chrome.action.onClicked.addListener(()=>chrome.tabs.create({url:chrome.runtime.getURL('console.html')}));
