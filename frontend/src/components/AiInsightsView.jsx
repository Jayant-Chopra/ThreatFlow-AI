import React, { useMemo, useState } from 'react';
import {
  Sparkles,
  AlertTriangle,
  ShieldCheck,
  Activity,
  Copy,
  Check,
  RotateCcw,
  GitFork,
  Info,
  Wrench,
  BookOpen,
} from 'lucide-react';
import sampleAiCompleted from '../fixtures/contracts/ai-completed.json';
import { SeverityBadge } from './SeverityBadge';

export function AiInsightsView({
  scan,
  aiOutput,
  isGeneratingAi,
  aiRequestError,
  onTriggerAi,
  onSelectPath,
  isDevMockMode,
}) {
  const [copiedId, setCopiedId] = useState(null);
  const [isPreviewingSample, setIsPreviewingSample] = useState(false);

  const findings = useMemo(() => scan?.analyzer?.findings || [], [scan]);
  const findingById = useMemo(
    () => new Map(findings.map((f) => [f.id, f])),
    [findings]
  );

  const handleCopy = (id, code) => {
    if (!code) return;
    navigator.clipboard.writeText(code);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  if (!scan || scan.status !== 'COMPLETED') {
    return (
      <div style={{ padding: '48px 24px', display: 'flex', justifyContent: 'center' }}>
        <div className="tf-card" style={{ maxWidth: 440, width: '100%', padding: 36, textAlign: 'center', color: '#6e6e73' }}>
          <Sparkles size={30} color="#0071e3" style={{ margin: '0 auto 10px' }} />
          <div style={{ fontWeight: 700, color: '#1d1d1f', fontSize: '1.05rem' }}>AI Fix Guide</div>
          <p style={{ fontSize: '0.86rem', marginTop: 6 }}>
            Run a scan first to generate an AI fix guide.
          </p>
        </div>
      </div>
    );
  }

  const effectiveAi = isPreviewingSample ? sampleAiCompleted : aiOutput;
  const status = effectiveAi?.status || null;
  const isBusy = !isPreviewingSample && (isGeneratingAi || status === 'QUEUED' || status === 'RUNNING');
  const insightsList = status === 'COMPLETED' ? effectiveAi?.insights || [] : [];
  const codeFixCount = insightsList.filter((ins) => Boolean(ins.remediation?.suggestedCode)).length;
  const mappedPathCount = new Set(insightsList.flatMap((ins) => ins.pathIds || [])).size;

  return (
    <div className="tf-fade-in" style={{ padding: '28px 24px 48px', display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Hero Banner Card */}
      <div
        className="tf-card"
        style={{
          padding: '20px 24px',
          background: 'linear-gradient(135deg, rgba(37, 99, 235, 0.075) 0%, rgba(124, 58, 237, 0.06) 48%, rgba(255, 255, 255, 0.96) 100%)',
          display: 'flex',
          flexDirection: 'column',
          gap: 14,
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <span
              style={{
                width: 38,
                height: 38,
                borderRadius: 10,
                background: 'linear-gradient(135deg, #2563eb 0%, #7c3aed 100%)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: '0 4px 14px rgba(37, 99, 235, 0.24)',
                flexShrink: 0,
              }}
            >
              <Sparkles size={18} color="#ffffff" />
            </span>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#0f172a' }}>
                  AI Remediation Workbench
                </h2>
                <span
                  style={{
                    fontSize: '0.67rem',
                    fontWeight: 700,
                    padding: '2px 8px',
                    borderRadius: 5,
                    background: 'rgba(124, 58, 237, 0.1)',
                    color: '#6d28d9',
                  }}
                >
                  Advisory Only
                </span>
              </div>
              <p style={{ fontSize: '0.82rem', color: '#475569', marginTop: 2 }}>
                Plain-English attack explanations and remediation code examples grounded in your scan.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            {isPreviewingSample && (
              <button className="tf-btn-ghost" onClick={() => setIsPreviewingSample(false)}>
                <span>Back to Live AI Status</span>
              </button>
            )}
            {!isPreviewingSample && (!effectiveAi || status === 'FAILED') && !isDevMockMode && (
              <button className="tf-btn-primary" disabled={isBusy} onClick={onTriggerAi}>
                {status === 'FAILED' ? <RotateCcw size={14} /> : <Sparkles size={14} />}
                <span>{status === 'FAILED' ? 'Retry' : 'Generate AI Fix Guide'}</span>
              </button>
            )}
          </div>
        </div>

        {status === 'COMPLETED' && (
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', paddingTop: 4 }}>
            <span style={{ fontSize: '0.76rem', fontWeight: 600, color: '#1d1d1f', background: 'rgba(255, 255, 255, 0.78)', border: '1px solid rgba(0, 0, 0, 0.06)', padding: '5px 12px', borderRadius: 999 }}>
              Explanations: <strong>{insightsList.length}</strong>
            </span>
            <span style={{ fontSize: '0.76rem', fontWeight: 600, color: '#1b8a2e', background: 'rgba(40, 205, 65, 0.12)', padding: '5px 12px', borderRadius: 999 }}>
              Code Fixes: <strong>{codeFixCount}</strong>
            </span>
            <span style={{ fontSize: '0.76rem', fontWeight: 600, color: '#0071e3', background: 'rgba(0, 113, 227, 0.1)', padding: '5px 12px', borderRadius: 999 }}>
              Linked Paths: <strong>{mappedPathCount}</strong>
            </span>
          </div>
        )}
      </div>

      {isPreviewingSample && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '11px 16px',
            borderRadius: 14,
            background: 'rgba(0, 113, 227, 0.08)',
            border: '1px solid rgba(0, 113, 227, 0.22)',
            fontSize: '0.82rem',
            color: '#1d1d1f',
          }}
        >
          <Info size={16} color="#0071e3" style={{ flexShrink: 0 }} />
          <span>
            <strong>Sample AI Preview:</strong> Showing synthetic AI output format only — your live scan results and Flow Map remain unchanged.
          </span>
        </div>
      )}

      {isBusy && (
        <div className="tf-card" style={{ padding: 40, textAlign: 'center', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <Activity size={28} color="#0071e3" className="pulse-dot" style={{ margin: '0 auto' }} />
          <div style={{ fontWeight: 700, fontSize: '1rem', color: '#1d1d1f' }}>Generating AI Fix Guide...</div>
          <p style={{ fontSize: '0.84rem', color: '#6e6e73' }}>
            Mapping scan paths and drafting safe remediation code examples.
          </p>
        </div>
      )}

      {!isPreviewingSample && (aiRequestError || status === 'FAILED') && !isBusy && (
        <div className="tf-card" style={{ padding: 24, display: 'flex', alignItems: 'flex-start', gap: 14 }}>
          <span style={{ width: 34, height: 34, borderRadius: 10, background: 'rgba(255, 149, 0, 0.12)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            <AlertTriangle size={18} color="#ff9500" />
          </span>
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.96rem', color: '#1d1d1f' }}>AI Service Not Connected Yet</div>
            <p style={{ fontSize: '0.86rem', color: '#6e6e73', marginTop: 4, lineHeight: 1.5 }}>
              {effectiveAi?.error?.message || aiRequestError}
            </p>
            {!isDevMockMode && (
              <button className="tf-btn-ghost" onClick={() => setIsPreviewingSample(true)} style={{ marginTop: 14 }}>
                <Sparkles size={14} />
                <span>Preview Sample AI Format</span>
              </button>
            )}
          </div>
        </div>
      )}

      {!isPreviewingSample && !effectiveAi && !isBusy && !aiRequestError && (
        <div className="tf-card" style={{ padding: 44, textAlign: 'center' }}>
          <Sparkles size={30} color="#0071e3" style={{ margin: '0 auto 10px' }} />
          <div style={{ fontWeight: 700, fontSize: '1.05rem', color: '#1d1d1f' }}>Ready to Explain</div>
          <p style={{ fontSize: '0.86rem', color: '#6e6e73', marginTop: 6 }}>
            Click <strong>Generate AI Fix Guide</strong> above for plain-English explanations and code fixes.
          </p>
        </div>
      )}

      {status === 'COMPLETED' && (
        <>
          {effectiveAi.report && (
            <div className="tf-card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <BookOpen size={15} color="#0071e3" />
                <span style={{ fontSize: '0.82rem', fontWeight: 700, color: '#0071e3' }}>Executive Summary</span>
              </div>
              <p style={{ fontSize: '0.94rem', color: '#1d1d1f', lineHeight: 1.65 }}>
                {effectiveAi.report.executiveSummary}
              </p>
              {effectiveAi.report.limitations?.length > 0 && (
                <div
                  style={{
                    fontSize: '0.78rem',
                    color: '#6e6e73',
                    background: 'rgba(0, 0, 0, 0.03)',
                    borderRadius: 10,
                    padding: '9px 12px',
                  }}
                >
                  <strong>Scope Note:</strong> {effectiveAi.report.limitations.join(' ')}
                </div>
              )}
            </div>
          )}

          {insightsList.length === 0 ? (
            <div className="tf-card" style={{ padding: 24, display: 'flex', alignItems: 'center', gap: 10, color: '#1b8a2e' }}>
              <ShieldCheck size={18} />
              <span>No vulnerabilities to fix.</span>
            </div>
          ) : (
            insightsList.map((insight, index) => {
              const finding = !isPreviewingSample ? findingById.get(insight.findingId) : null;
              const hasCode = Boolean(insight.remediation?.suggestedCode);

              return (
                <div key={insight.findingId} className="tf-card tf-card-interactive" style={{ padding: '22px 24px', display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <span
                        className="mono"
                        style={{
                          width: 30,
                          height: 30,
                          borderRadius: 9,
                          background: 'rgba(0, 113, 227, 0.1)',
                          color: '#0071e3',
                          fontSize: '0.78rem',
                          fontWeight: 700,
                          display: 'inline-flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          flexShrink: 0,
                        }}
                      >
                        {String(index + 1).padStart(2, '0')}
                      </span>

                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span style={{ fontWeight: 700, fontSize: '1.02rem', color: '#1d1d1f' }}>
                            {finding?.title || insight.findingId}
                          </span>
                          {finding?.severity && <SeverityBadge severity={finding.severity} compact />}
                        </div>
                        {finding && (
                          <div className="mono" style={{ fontSize: '0.76rem', color: '#86868b', marginTop: 2 }}>
                            {finding.file}:{finding.line}
                          </div>
                        )}
                      </div>
                    </div>

                    {!isPreviewingSample && insight.pathIds?.length > 0 && onSelectPath && (
                      <button
                        className="tf-btn-ghost"
                        style={{ padding: '6px 13px', fontSize: '0.78rem', color: '#0071e3' }}
                        onClick={() => onSelectPath(insight.pathIds[0])}
                      >
                        <GitFork size={13} />
                        <span>View Flow Map</span>
                      </button>
                    )}
                  </div>

                  <div
                    style={{
                      background: 'rgba(0, 0, 0, 0.025)',
                      border: '1px solid rgba(0, 0, 0, 0.05)',
                      borderRadius: 12,
                      padding: '12px 15px',
                    }}
                  >
                    <div style={{ fontSize: '0.72rem', fontWeight: 700, color: '#6e6e73', marginBottom: 4 }}>
                      Why this happens
                    </div>
                    <p style={{ fontSize: '0.88rem', color: '#1d1d1f', lineHeight: 1.6 }}>
                      {insight.attackPathExplanation || insight.explanation}
                    </p>
                  </div>

                  <div
                    style={{
                      background: 'rgba(40, 205, 65, 0.07)',
                      border: '1px solid rgba(40, 205, 65, 0.22)',
                      borderRadius: 14,
                      padding: '15px 17px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                      <span style={{ fontSize: '0.78rem', fontWeight: 700, color: '#1b8a2e', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <Wrench size={13} />
                        <span>Recommended Fix</span>
                      </span>
                      {hasCode && (
                        <button
                          type="button"
                          onClick={() => handleCopy(insight.findingId, insight.remediation.suggestedCode)}
                          style={{
                            background: 'rgba(255, 255, 255, 0.85)',
                            border: '1px solid rgba(0, 0, 0, 0.08)',
                            borderRadius: 999,
                            padding: '4px 10px',
                            color: copiedId === insight.findingId ? '#1b8a2e' : '#1d1d1f',
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 5,
                            fontSize: '0.73rem',
                            fontWeight: 600,
                          }}
                        >
                          {copiedId === insight.findingId ? <Check size={12} color="#28cd41" /> : <Copy size={12} />}
                          <span>{copiedId === insight.findingId ? 'Copied' : 'Copy Fix'}</span>
                        </button>
                      )}
                    </div>
                    <p style={{ fontSize: '0.86rem', color: '#1d1d1f', lineHeight: 1.55 }}>{insight.remediation?.summary}</p>
                    {hasCode && (
                      <div
                        style={{
                          marginTop: 12,
                          borderRadius: 12,
                          overflow: 'hidden',
                          background: '#1e1f24',
                          border: '1px solid rgba(0, 0, 0, 0.14)',
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            padding: '7px 12px',
                            background: 'rgba(255, 255, 255, 0.06)',
                            borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
                          }}
                        >
                          <div style={{ display: 'flex', gap: 6 }}>
                            <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#ff5f57' }} />
                            <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#febc2e' }} />
                            <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#28c840' }} />
                          </div>
                          <span className="mono" style={{ fontSize: '0.68rem', color: '#9ca3af' }}>
                            Suggested Safe Example
                          </span>
                        </div>
                        <pre
                          className="mono"
                          style={{
                            padding: '13px 15px',
                            fontSize: '0.78rem',
                            color: '#e5e7eb',
                            overflowX: 'auto',
                            margin: 0,
                          }}
                        >
                          {insight.remediation.suggestedCode}
                        </pre>
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </>
      )}
    </div>
  );
}
