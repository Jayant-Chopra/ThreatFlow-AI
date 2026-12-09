import React, { useMemo, useState, useEffect, useRef } from 'react';
import {
  Search,
  LayoutGrid,
  GitFork,
  List,
  Sparkles,
  Play,
  History,
  FileDown,
  ShieldAlert,
  CornerDownLeft,
  X,
} from 'lucide-react';

export function CommandPalette({
  onClose,
  onSelectTab,
  onSelectFinding,
  onSelectPath,
  onRunScan,
  onOpenHistory,
  onExportMarkdown,
  findings = [],
  attackPaths = [],
  isDevMockMode,
}) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const items = useMemo(() => {
    const base = [
      { id: 'nav-story', group: 'Views', label: 'Overview — Security Posture Cockpit', icon: LayoutGrid, shortcut: 'View', action: () => onSelectTab('story') },
      { id: 'nav-graph', group: 'Views', label: 'Attack Graph — Interactive Flow Map', icon: GitFork, shortcut: 'View', action: () => onSelectTab('graph') },
      { id: 'nav-table', group: 'Views', label: 'Vulnerabilities — Split-Pane Triage Grid', icon: List, shortcut: 'View', action: () => onSelectTab('table') },
      { id: 'nav-ai', group: 'Views', label: 'AI Remediation — Advisory Fix Guide', icon: Sparkles, shortcut: 'View', action: () => onSelectTab('ai') },
    ];

    if (!isDevMockMode) {
      base.push(
        { id: 'act-scan', group: 'Actions', label: 'Run Security Scan on Selected Project', icon: Play, shortcut: 'Run', action: onRunScan },
        { id: 'act-history', group: 'Actions', label: 'Open Scan History Drawer', icon: History, shortcut: 'Panel', action: onOpenHistory }
      );
    }

    if (onExportMarkdown) {
      base.push({
        id: 'act-export-md',
        group: 'Actions',
        label: 'Export Markdown Audit Report',
        icon: FileDown,
        shortcut: '.md',
        action: onExportMarkdown,
      });
    }

    for (const p of attackPaths.slice(0, 8)) {
      const routeText = p.route ? `${p.route.method} ${p.route.path}` : p.finding?.route || '';
      base.push({
        id: `path-${p.id}`,
        group: 'Attack Paths',
        label: `${p.title}${routeText ? ` (${routeText})` : ''}`,
        sub: `${p.severity} • ${p.steps?.length || p.nodeIds?.length || 0} hops`,
        icon: GitFork,
        shortcut: 'Map',
        action: () => onSelectPath(p.id),
      });
    }

    for (const f of findings.slice(0, 15)) {
      base.push({
        id: `finding-${f.id}`,
        group: 'Findings',
        label: `[${f.severity}] ${f.title}`,
        sub: `${f.file}:${f.line}${f.route ? ` • ${f.route}` : ''}`,
        icon: ShieldAlert,
        shortcut: 'Inspect',
        action: () => onSelectFinding(f.id),
      });
    }

    const q = query.trim().toLowerCase();
    if (!q) return base.slice(0, 12);
    return base
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          (item.sub || '').toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)
      )
      .slice(0, 14);
  }, [
    query,
    findings,
    attackPaths,
    isDevMockMode,
    onSelectTab,
    onSelectFinding,
    onSelectPath,
    onRunScan,
    onOpenHistory,
    onExportMarkdown,
  ]);

  const safeIndex = items.length > 0 ? Math.min(selectedIndex, items.length - 1) : 0;

  const handleKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length > 0) setSelectedIndex((i) => (i + 1) % items.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length > 0) setSelectedIndex((i) => (i - 1 + items.length) % items.length);
    } else if (e.key === 'Enter' && items[safeIndex]) {
      e.preventDefault();
      items[safeIndex].action?.();
      onClose();
    }
  };

  return (
    <div
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 120,
        background: 'rgba(15, 23, 42, 0.28)',
        backdropFilter: 'blur(6px)',
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        paddingTop: '12vh',
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
        className="tf-fade-in"
        style={{
          width: 620,
          maxWidth: '92vw',
          background: 'rgba(255, 255, 255, 0.97)',
          border: '1px solid rgba(15, 23, 42, 0.14)',
          borderRadius: 14,
          boxShadow: '0 24px 60px rgba(15, 23, 42, 0.22)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '13px 16px',
            borderBottom: '1px solid rgba(15, 23, 42, 0.08)',
          }}
        >
          <Search size={16} color="#64748b" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Jump to view, finding, CWE, file, or run action..."
            style={{
              flex: 1,
              border: 'none',
              outline: 'none',
              fontSize: '0.92rem',
              color: '#0f172a',
              background: 'transparent',
            }}
          />
          <button
            type="button"
            onClick={onClose}
            style={{
              border: 'none',
              background: 'rgba(15, 23, 42, 0.06)',
              borderRadius: 6,
              width: 24,
              height: 24,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#475569',
              cursor: 'pointer',
            }}
          >
            <X size={13} />
          </button>
        </div>

        <div style={{ maxHeight: 360, overflowY: 'auto', padding: 8, display: 'flex', flexDirection: 'column', gap: 2 }}>
          {items.length === 0 ? (
            <div style={{ padding: '28px 16px', textAlign: 'center', fontSize: '0.84rem', color: '#64748b' }}>
              No matching views, paths, or findings.
            </div>
          ) : (
            items.map((item, idx) => {
              const Icon = item.icon;
              const isSelected = idx === safeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => {
                    item.action?.();
                    onClose();
                  }}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    padding: '9px 12px',
                    borderRadius: 9,
                    border: 'none',
                    cursor: 'pointer',
                    textAlign: 'left',
                    background: isSelected ? 'rgba(37, 99, 235, 0.09)' : 'transparent',
                    color: '#0f172a',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                    <span
                      style={{
                        width: 28,
                        height: 28,
                        borderRadius: 7,
                        background: isSelected ? '#2563eb' : 'rgba(15, 23, 42, 0.05)',
                        color: isSelected ? '#ffffff' : '#475569',
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        flexShrink: 0,
                      }}
                    >
                      <Icon size={14} />
                    </span>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: '0.84rem', fontWeight: 600, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {item.label}
                      </div>
                      {item.sub && (
                        <div className="mono" style={{ fontSize: '0.72rem', color: '#64748b' }}>
                          {item.sub}
                        </div>
                      )}
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                    <span className="tf-kbd">{item.group}</span>
                    {isSelected && <CornerDownLeft size={12} color="#2563eb" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div
          style={{
            padding: '8px 14px',
            borderTop: '1px solid rgba(15, 23, 42, 0.07)',
            background: '#f8fafc',
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: '0.72rem',
            color: '#64748b',
          }}
        >
          <span>Navigate with ↑ ↓ • Enter to open</span>
          <span>Esc to close</span>
        </div>
      </div>
    </div>
  );
}
