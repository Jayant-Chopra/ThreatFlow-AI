require('dotenv').config();

const express = require('express');
const cors = require('cors');
const scanRoutes = require('./routes/scan');
const { initializeStore, disconnectStore } = require('./services/store');
const { builtInProjects } = require('./services/projectCatalog');
const { startScanWorker, stopScanWorker } = require('./services/scanWorker');
const { startAiWorker, stopAiWorker } = require('./services/aiWorker');

const app = express();
const PORT = process.env.PORT || 3005;

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use('/api', scanRoutes);

app.get('/', (req, res) => {
  res.json({
    name: 'ThreatFlow AI Backend',
    status: 'running',
    documentation: '/api/health',
  });
});

app.use((err, req, res, next) => {
  const status = err.code === 'LIMIT_FILE_SIZE' ? 413 : (err.status || 500);
  const code = status === 413
    ? 'UPLOAD_TOO_LARGE'
    : (status < 500 ? 'INVALID_REQUEST' : 'INTERNAL_ERROR');
  const message = status === 413
    ? (err.code === 'LIMIT_FILE_SIZE' ? 'Uploaded file exceeds the 50 MB limit.' : err.message)
    : (status < 500 ? err.message : 'An unexpected backend error occurred.');

  if (status >= 500) console.error('Backend request failed:', err.message);
  res.status(status).json({ error: { code, message } });
});

async function start() {
  const { persistence } = await initializeStore(builtInProjects);
  startScanWorker();
  startAiWorker();
  const server = app.listen(PORT, () => {
    console.log(`ThreatFlow AI backend running on http://localhost:${PORT} (${persistence} persistence)`);
  });

  const shutdown = () => {
    server.close(async () => {
      await stopAiWorker();
      await stopScanWorker();
      await disconnectStore();
      process.exit(0);
    });
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  return server;
}

if (require.main === module) {
  start().catch((error) => {
    console.error(`Backend startup failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { app, start };
