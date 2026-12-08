import { AnnaAppRuntime } from '/static/anna-apps/_sdk/latest/index.js';
import { startWorkbench } from './workbench.js';

try {
  const anna = await AnnaAppRuntime.connect();
  anna.onThemeChange?.(({ theme }) => { document.documentElement.dataset.theme = theme; });
  startWorkbench(document, anna);
} catch {
  const connection = document.getElementById('connection');
  if (connection) connection.textContent = 'Anna unavailable';
  const error = document.getElementById('connection-error');
  if (error) {
    error.textContent = 'ProofGate could not connect to Anna. Reopen the app window to try again.';
    error.hidden = false;
  }
}
