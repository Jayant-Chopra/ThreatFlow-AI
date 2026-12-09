import { Globe, Code2, LogIn, Boxes, AlertOctagon, ShieldAlert, Cpu } from 'lucide-react';

export const NODE_CATEGORY_THEMES = {
  ROUTE: { icon: Globe, title: 'Web URL', accent: '#af52de', bg: 'rgba(175, 82, 222, 0.12)' },
  FUNCTION: { icon: Code2, title: 'Function', accent: '#6e6e73', bg: 'rgba(110, 110, 115, 0.12)' },
  SOURCE: { icon: LogIn, title: 'User Input', accent: '#ff9500', bg: 'rgba(255, 149, 0, 0.14)' },
  VARIABLE: { icon: Boxes, title: 'Variable', accent: '#0071e3', bg: 'rgba(0, 113, 227, 0.12)' },
  SINK: { icon: AlertOctagon, title: 'Sensitive', accent: '#ff3b30', bg: 'rgba(255, 59, 48, 0.14)' },
  FINDING: { icon: ShieldAlert, title: 'Issue', accent: '#ff3b30', bg: 'rgba(255, 59, 48, 0.14)' },
};

export function getNodeCategoryTheme(category) {
  const key = String(category || 'FUNCTION').toUpperCase();
  return (
    NODE_CATEGORY_THEMES[key] || {
      icon: Cpu,
      title: key,
      accent: '#6e6e73',
      bg: 'rgba(110, 110, 115, 0.12)',
    }
  );
}
