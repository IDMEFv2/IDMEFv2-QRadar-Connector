const consoleLog = document.getElementById('consoleLog');
let logInterval = null;

function setPollingButtons(active) {
  document.getElementById('startPolling').disabled = !!active;
  document.getElementById('stopPolling').disabled = !active;
}

async function syncPollingState() {
  const res = await fetch('api/polling/status');
  if (!res.ok) return null;

  const data = await res.json();
  const active = !!data.active;
  setPollingButtons(active);

  if (active) {
    if (!logInterval) {
      logInterval = setInterval(fetchLogs, 3000);
    }
    fetchLogs();
  } else if (logInterval) {
    clearInterval(logInterval);
    logInterval = null;
  }

  return active;
}

const STATIC_FIELD_IDS = [
  'static_analyzer_name', 'static_analyzer_hostname', 'static_analyzer_ip',
  'static_sensor_name', 'static_sensor_hostname', 'static_sensor_ip',
  'static_qradar_version'
];

function setupWriteOnlyPasswordField(fieldId, hasValue, defaultPlaceholder, setPlaceholder = '(password already set)') {
  const el = document.getElementById(fieldId);
  el.value = '';
  if (hasValue) {
    el.placeholder = setPlaceholder;
    el.required = false;
  } else {
    el.placeholder = defaultPlaceholder;
  }
}

window.addEventListener('load', async () => {
  try {
    const active = await syncPollingState();
    if (active) {
      logToConsole('Polling is already running.');
    }

    const configRes = await fetch('api/config/get');
    if (configRes.ok) {
      const configData = await configRes.json();
      document.getElementById('username').value = configData.username || '';
      document.getElementById('receiver_ip').value = configData.concerto_ip || '';
      document.getElementById('qradar').value = configData.qradar_host || '';
      document.getElementById('ignore_status_open').checked = !!configData.ignore_status_open;
      document.getElementById('ignore_status_closed').checked = !!configData.ignore_status_closed;
      document.getElementById('ignore_status_hidden').checked = !!configData.ignore_status_hidden;
      document.getElementById('receiver_username').value = configData.receiver_username || '';
      document.getElementById('verify_ssl_qradar').checked = !!configData.verify_ssl_qradar;
      document.getElementById('verify_ssl_receiver').checked = !!configData.verify_ssl_receiver;
      document.getElementById('clear_receiver_credentials').checked = false;
      document.getElementById('clear_token').checked = false;
      document.getElementById('clear_qradar_credentials').checked = false;
      document.getElementById('use_static_analyzer_data').checked = !!configData.use_static_analyzer_data;
      STATIC_FIELD_IDS.forEach(id => {
        document.getElementById(id).value = configData[id] || '';
      });

      setupWriteOnlyPasswordField('password', configData.has_password, 'Password');
      setupWriteOnlyPasswordField('receiver_password', configData.has_receiver_password, 'Receiver password');
      setupWriteOnlyPasswordField('token', configData.has_token, 'SEC token', '(token already set)');
    }
  } catch (e) {
    logToConsole('Error fetching polling status: ' + e.message);
  }
});

function logToConsole(msg) {
  consoleLog.textContent += msg + '\n';
  consoleLog.scrollTop = consoleLog.scrollHeight;

  fetch('/api/polling/send_log', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: msg })
  }).catch(err => console.error('Failed to send log to backend:', err));
}

document.getElementById('credentialsForm').addEventListener('submit', async e => {
  e.preventDefault();
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const ignoreStatusOpen = document.getElementById('ignore_status_open').checked;
  const ignoreStatusClosed = document.getElementById('ignore_status_closed').checked;
  const ignoreStatusHidden = document.getElementById('ignore_status_hidden').checked;
  const receiver_ip = document.getElementById('receiver_ip').value;
  const qradar = document.getElementById('qradar').value;
  const receiverUsername = document.getElementById('receiver_username').value;
  const receiverPassword = document.getElementById('receiver_password').value;
  const verifySslQradar = document.getElementById('verify_ssl_qradar').checked;
  const verifySslReceiver = document.getElementById('verify_ssl_receiver').checked;
  const clearReceiverCredentials = document.getElementById('clear_receiver_credentials').checked;
  const token = document.getElementById('token').value;
  const clearToken = document.getElementById('clear_token').checked;
  const clearQradarCredentials = document.getElementById('clear_qradar_credentials').checked;

  try {
    const payload = {
      username,
      concerto_ip: receiver_ip,
      qradar_host: qradar,
      ignore_status_open: ignoreStatusOpen,
      ignore_status_closed: ignoreStatusClosed,
      ignore_status_hidden: ignoreStatusHidden,
      receiver_username: receiverUsername,
      verify_ssl_qradar: verifySslQradar,
      verify_ssl_receiver: verifySslReceiver,
      clear_receiver_credentials: clearReceiverCredentials,
      clear_token: clearToken,
      clear_qradar_credentials: clearQradarCredentials
    };

    if (password.trim()) {
      payload.password = password;
    }
    if (receiverPassword.trim()) {
      payload.receiver_password = receiverPassword;
    }
    if (token.trim()) {
      payload.token = token;
    }

    const res = await fetch('api/config/update', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });

    if (res.ok) {
      const result = await res.json();

      if (result.cleared_receiver_credentials) {
        document.getElementById('receiver_username').value = '';
      }

      setupWriteOnlyPasswordField('password', result.has_password, 'Password');
      setupWriteOnlyPasswordField('receiver_password', result.has_receiver_password, 'Receiver password');
      setupWriteOnlyPasswordField('token', result.has_token, 'SEC token', '(token already set)');

      document.getElementById('clear_receiver_credentials').checked = false;
      document.getElementById('clear_token').checked = false;
      document.getElementById('clear_qradar_credentials').checked = false;
      if (result.cleared_qradar_credentials) {
        document.getElementById('username').value = '';
      }

      logToConsole(`Saved credentials and Receiver IP: ${username}/****** @ ${receiver_ip}`);
    } else {
      const err = await res.json();
      logToConsole(`Error saving config: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Failed to update config: ${err.message}`);
  }
});

document.getElementById('staticValuesForm').addEventListener('submit', async e => {
  e.preventDefault();
  const payload = {
    use_static_analyzer_data: document.getElementById('use_static_analyzer_data').checked
  };
  STATIC_FIELD_IDS.forEach(id => {
    payload[id] = document.getElementById(id).value.trim();
  });

  try {
    const res = await fetch('api/config/update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (res.ok) {
      logToConsole(`Saved static Analyzer/Sensor values (static mode ${payload.use_static_analyzer_data ? 'ON' : 'OFF'}).`);
    } else {
      const err = await res.json();
      logToConsole(`Error saving static values: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Failed to save static values: ${err.message}`);
  }
});

document.getElementById('startPolling').addEventListener('click', async () => {
  try {
    const res = await fetch('api/polling/start', {
      method: 'POST',
    });

    if (res.ok) {
        logToConsole('Polling started.');
        setPollingButtons(true);
        if (!logInterval) logInterval = setInterval(fetchLogs, 3000);
    } else {
        const err = await res.json();
        logToConsole(`Error starting polling: ${err.error || 'Unknown error'}`);
        if ((err.error || '').toLowerCase().includes('already running')) {
          const active = await syncPollingState();
          if (active) {
            logToConsole('Detected active polling and UI was resynced.');
          }
        }
    }
  } catch (err) {
    logToConsole(`Request failed: ${err.message}`);
  }
});

document.getElementById('stopPolling').addEventListener('click', async () => {
  try {
    const res = await fetch('api/polling/stop', {
      method: 'POST',
    });

    if (res.ok) {
      logToConsole('Polling stopped.');
      await fetchLogs();
      await syncPollingState();
    } else {
      const err = await res.json();
      logToConsole(`Error stopping polling: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Request failed: ${err.message}`);
  }
});

async function fetchLogs() {
  try {
    const res = await fetch('api/polling/logs');
    if (res.ok) {
      const entries = await res.json();
      const lines = entries.map(e => {
        const d = new Date(e.ts);
        const hhmmss = d.toLocaleTimeString(undefined, { hour12: false });
        return `[${hhmmss}] ${e.msg}`;
      });
      consoleLog.textContent = lines.join('\n') + '\n';
      consoleLog.scrollTop = consoleLog.scrollHeight;
    }
  } catch (e) {
    console.error("Error fetching logs:", e);
  }
}

document.getElementById('clearCategoryCache').addEventListener('click', async () => {
  if (!confirm('Clear category cache? It will be rebuilt automatically from QRadar on next use.')) {
    return;
  }
  try {
    const res = await fetch('api/category-cache/clear', {
      method: 'POST'
    });

    if (res.ok) {
      logToConsole('Category cache cleared.');
    } else {
      const err = await res.json();
      logToConsole(`Error clearing category cache: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Failed to clear category cache: ${err.message}`);
  }
});

document.getElementById('clearAlertIdMap').addEventListener('click', async () => {
  if (!confirm('Clear alert history? The next alert for each offense ID will be treated as new.')) {
    return;
  }
  try {
    const res = await fetch('api/alert-id-map/clear', {
      method: 'POST'
    });

    if (res.ok) {
      logToConsole('Alert history cleared. Next alert for each offense ID will be treated as new.');
    } else {
      const err = await res.json();
      logToConsole(`Error clearing alert history: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Failed to clear alert history: ${err.message}`);
  }
});

document.getElementById('clearConsole').addEventListener('click', async () => {
  try {
    const res = await fetch('api/polling/logs/clear', {
      method: 'POST'
    });

    if (res.ok) {
      consoleLog.textContent = "";
      await fetchLogs();
    } else {
      const err = await res.json();
      logToConsole(`Error clearing console history: ${err.error || 'Unknown error'}`);
    }
  } catch (err) {
    logToConsole(`Failed to clear console history: ${err.message}`);
  }
});

