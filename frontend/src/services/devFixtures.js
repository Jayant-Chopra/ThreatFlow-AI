import scanCompletedFixture from '../fixtures/contracts/scan-completed.json';
import scanSafeFixture from '../fixtures/contracts/scan-safe.json';
import analyzerPartialFixture from '../fixtures/contracts/analyzer-partial.json';
import graphSafeFixture from '../fixtures/contracts/graph-safe.json';
import aiCompletedFixture from '../fixtures/contracts/ai-completed.json';
import aiQueuedFixture from '../fixtures/contracts/ai-queued.json';
import aiFailedFixture from '../fixtures/contracts/ai-failed.json';

export const DEV_FIXTURE_SCENARIOS = [
  { id: 'fixture-mixed', label: 'Fixture: Mixed (SQLi Flow + Standalone TLS)' },
  { id: 'fixture-safe', label: 'Fixture: Safe Clean Scan (0 Findings)' },
  { id: 'fixture-partial', label: 'Fixture: Partial Coverage (Parse Error)' },
];

export function getDevFixtureBundle(scenarioId) {
  if (scenarioId === 'fixture-safe') {
    return {
      scan: scanSafeFixture,
      ai: null,
      projects: [
        { id: 'project_001', name: 'contract-demo' },
        { id: 'project_002', name: 'safe-demo' },
      ],
      scans: [
        { id: scanCompletedFixture.id, status: scanCompletedFixture.status, createdAt: scanCompletedFixture.createdAt },
        { id: scanSafeFixture.id, status: scanSafeFixture.status, createdAt: scanSafeFixture.createdAt },
      ],
    };
  }

  if (scenarioId === 'fixture-partial') {
    return {
      scan: {
        id: 'scan_partial_003',
        status: 'COMPLETED',
        createdAt: '2026-11-30T06:10:00Z',
        completedAt: '2026-11-30T06:10:02Z',
        analyzer: analyzerPartialFixture,
        graph: graphSafeFixture,
        error: null,
      },
      ai: null,
      projects: [
        { id: 'project_001', name: 'contract-demo' },
        { id: 'project_002', name: 'safe-demo' },
      ],
      scans: [
        { id: scanCompletedFixture.id, status: scanCompletedFixture.status, createdAt: scanCompletedFixture.createdAt },
        { id: scanSafeFixture.id, status: scanSafeFixture.status, createdAt: scanSafeFixture.createdAt },
        { id: 'scan_partial_003', status: 'COMPLETED', createdAt: '2026-11-30T06:10:00Z' },
      ],
    };
  }

  return {
    scan: scanCompletedFixture,
    ai: aiCompletedFixture,
    aiVariants: {
      completed: aiCompletedFixture,
      queued: aiQueuedFixture,
      failed: aiFailedFixture,
    },
    projects: [
      { id: 'project_001', name: 'contract-demo' },
      { id: 'project_002', name: 'safe-demo' },
    ],
    scans: [
      { id: scanCompletedFixture.id, status: scanCompletedFixture.status, createdAt: scanCompletedFixture.createdAt },
      { id: scanSafeFixture.id, status: scanSafeFixture.status, createdAt: scanSafeFixture.createdAt },
    ],
  };
}
