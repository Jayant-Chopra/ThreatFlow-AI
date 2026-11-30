import React, { useState } from 'react';
import {
  Sparkles,
  AlertTriangle,
  ShieldCheck,
  Activity,
  Copy,
  Check,
  RotateCcw,
  GitFork,
} from 'lucide-react';

export function AiInsightsView({
  scan,
  aiOutput,
  isGeneratingAi,
  aiRequestError,
  onTriggerAi,
  onSelectPath,
  isDevMockMode,
  onPreviewSample,
}) {
  const [copiedId, setCopiedId] = useState(null);
  const findings = scan?.analyzer?.findings || [];
  const findingById = new Map(findings.map((f) => [f.id, f]));

  const handleCopy = (id, code) => {
    if (!code) return;
    navigator.clipboard.writeText(code);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  if (!scan || scan.status !== 'COMPLETED') {
    return (
      <div style={{ padding: 48, textAlign: 'center', color: '#6e6e73' }}>
        Run a scan first to generate an AI fix guide.
      </div>
    );
  }

  const status = aiOutput?.status || null;
  const isBusy = isGeneratingAi || status === 'QUEUED' || status === 'RUNNING';

  return (
    <div style={{ padding: '28px 24px 48px', display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="tf-card" style={{ padding: '20px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#1d1d1f', display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={18} color="#0071e3" />
            <span>AI Fix Guide</span>
          </h2>
          <p style={{ fontSize: '0.84rem', color: '#6e6e73', marginTop: 2 }}>
            Advisory explanations and safe code examples.
          </p>
        </div>

        {(!aiOutput || status === 'FAILED') && !isDevMockMode && (
          <button className="tf-btn-primary" disabled={isBusy} onClick={onTriggerAi}>
            {status === 'FAILED' ? <RotateCcw size={14} /> : <Sparkles size={14} />}
            <span>{status === 'FAILED' ? 'Retry' : 'Generate AI Fix Guide'}</span>
          </button>
        )}
      </div>

      {isBusy && (
        <div className="tf-card" style={{ padding: 36, textAlign: 'center' }}>
          <Activity size={26} color="#0071e3" className="pulse-dot" style={{ margin: '0 auto 10px' }} />
          <div style={{ fontWeight: 600, color: '#1d1d1f' }}>Generating explanations...</div>
        </div>
      )}

      {(aiRequestError || status === 'FAILED') && !isBusy && (
        <div className="tf-card" style={{ padding: 24, display: 'flex', alignItems: 'flex-start', gap: 14 }}>
          <AlertTriangle size={20} color="#ff9500" style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <div style={{ fontWeight: 600, fontSize: '0.96rem', color: '#1d1d1f' }}>AI Service Not Connected Yet</div>
            <p style={{ fontSize: '0.86rem', color: '#6e6e73', marginTop: 4, lineHeight: 1.5 }}>
              {aiOutput?.error?.message || aiRequestError}
            </p>
            {onPreviewSample && !isDevMockMode && (
              <button className="tf-btn-ghost" onClick={onPreviewSample} style={{ marginTop: 14 }}>
                <Sparkles size={14} />
                <span>Preview Sample AI Report</span>
              </button>
            )}
          </div>
        </div>
      )}

      {!aiOutput && !isBusy && !aiRequestError && (
        <div className="tf-card" style={{ padding: 40, textAlign: 'center' }}>
          <Sparkles size={28} color="#0071e3" style={{ margin: '0 auto 10px' }} />
          <div style={{ fontWeight: 600, fontSize: '1rem', color: '#1d1d1f' }}>Ready to Explain</div>
          <p style={{ fontSize: '0.86rem', color: '#6e6e73', marginTop: 4 }}>
            Click <strong>Generate AI Fix Guide</strong> above for plain-English explanations and code fixes.
          </p>
        </div>
      )}

      {status === 'COMPLETED' && (
        <>
          {aiOutput.report && (
            <div className="tf-card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#0071e3' }}>Summary</div>
              <p style={{ fontSize: '0.94rem', color: '#1d1d1f', lineHeight: 1.6 }}>
                {aiOutput.report.executiveSummary}
              </p>
              {aiOutput.report.limitations?.length > 0 && (
                <div style={{ fontSize: '0.78rem', color: '#86868b' }}>
                  Note: {aiOutput.report.limitations.join(' ')}
                </div>
              )}
            </div>
          )}

          {(aiOutput.insights || []).length === 0 ? (
            <div className="tf-card" style={{ padding: 24, display: 'flex', alignItems: 'center', gap: 10, color: '#1b8a2e' }}>
              <ShieldCheck size={18} />
              <span>No vulnerabilities to fix.</span>
            </div>
          ) : (
            (aiOutput.insights || []).map((insight) => {
              const finding = findingById.get(insight.findingId);
              const hasCode = Boolean(insight.remediation?.suggestedCode);

              return (
                <div key={insight.findingId} className="tf-card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: '1rem', color: '#1d1d1f' }}>{finding?.title || insight.findingId}</div>
                      {finding && (
                        <div className="mono" style={{ fontSize: '0.76rem', color: '#86868b' }}>
                          {finding.file}:{finding.line}
                        </div>
                      )}
                    </div>

                    {insight.pathIds?.length > 0 && onSelectPath && (
                      <button
                        className="tf-btn-ghost"
                        style={{ padding: '6px 12px', fontSize: '0.78rem' }}
                        onClick={() => onSelectPath(insight.pathIds[0])}
                      >
                        <GitFork size={13} />
                        <span>View Map</span>
                      </button>
                    )}
                  </div>

                  <p style={{ fontSize: '0.88rem', color: '#3a3a3c', lineHeight: 1.6 }}>
                    {insight.attackPathExplanation || insight.explanation}
                  </p>

                  <div style={{ background: 'rgba(40, 205, 65, 0.08)', border: '1px solid rgba(40, 205, 65, 0.22)', borderRadius: 12, padding: '14px 16px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                      <span style={{ fontSize: '0.76rem', fontWeight: 700, color: '#1b8a2e' }}>Suggested Fix</span>
                      {hasCode && (
                        <button
                          onClick={() => handleCopy(insight.findingId, insight.remediation.suggestedCode)}
                          style={{ background: 'none', border: 'none', color: '#6e6e73', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 4, fontSize: '0.76rem', fontWeight: 500 }}
                        >
                          {copiedId === insight.findingId ? <Check size={13} color="#28cd41" /> : <Copy size={13} />}
                          <span>{copiedId === insight.findingId ? 'Copied' : 'Copy'}</span>
                        </button>
                      )}
                    </div>
                    <p style={{ fontSize: '0.84rem', color: '#1d1d1f' }}>{insight.remediation?.summary}</p>
                    {hasCode && (
                      <pre
                        className="mono"
                        style={{
                          marginTop: 10,
                          padding: 12,
                          borderRadius: 10,
                          background: '#ffffff',
                          border: '1px solid rgba(0, 0, 0, 0.07)',
                          fontSize: '0.78rem',
                          color: '#1d1d1f',
                          overflowX: 'auto',
                        }}
                      >
                        {insight.remediation.suggestedCode}
                      </pre>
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
