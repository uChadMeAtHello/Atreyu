const DEFAULTS = {
  armed: false,
  apiBaseUrl: 'http://127.0.0.1:8787',
  extensionToken: '',
  allowedHostPorts: ['localhost:3000', '127.0.0.1:3000', 'host.docker.internal:3000'],
  mapLocalhostToDockerInternal: true,
  statsAccepted: 0,
  statsDropped: 0
};

let currentArmed = false;

function renderBadge(armed) {
  const badge = document.getElementById('arm-badge');
  const btn = document.getElementById('btn-toggle');
  badge.textContent = armed ? 'ARMED (ROE LOCKED)' : 'DISARMED';
  badge.className = armed ? 'pill on' : 'pill off';
  btn.textContent = armed ? 'DISARM' : 'ARM CAPTURE';
}

document.addEventListener('DOMContentLoaded', () => {
  chrome.storage.local.get(DEFAULTS, (st) => {
    currentArmed = Boolean(st.armed);
    document.getElementById('api-url').value = st.apiBaseUrl;
    document.getElementById('ext-token').value = st.extensionToken;
    document.getElementById('allowlist').value = (st.allowedHostPorts || []).join('\n');
    document.getElementById('map-docker').checked = Boolean(st.mapLocalhostToDockerInternal);
    document.getElementById('stats').textContent =
      `Accepted: ${st.statsAccepted || 0} | Dropped Out-of-Scope: ${st.statsDropped || 0}`;
    renderBadge(currentArmed);
  });

  const saveConfig = (nextArmed) => {
    const lines = document.getElementById('allowlist').value
      .split('\n')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    chrome.storage.local.set({
      armed: nextArmed,
      apiBaseUrl: document.getElementById('api-url').value.trim(),
      extensionToken: document.getElementById('ext-token').value.trim(),
      allowedHostPorts: lines,
      mapLocalhostToDockerInternal: document.getElementById('map-docker').checked
    });
    currentArmed = nextArmed;
    renderBadge(currentArmed);
  };

  document.getElementById('btn-save').addEventListener('click', () => saveConfig(currentArmed));
  document.getElementById('btn-toggle').addEventListener('click', () => saveConfig(!currentArmed));
  document.getElementById('btn-flush').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'FLUSH_NOW' }, (res) => {
      document.getElementById('stats').textContent =
        res && res.error ? `Flush error: ${res.error}` : `Flushed ${res?.flushed ?? 0} exchanges`;
    });
  });
});
