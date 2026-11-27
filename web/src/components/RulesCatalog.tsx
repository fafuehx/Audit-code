import { useMemo, useState } from 'react';
import { BookOpen, Search } from 'lucide-react';
import type { Category, RuleInfo } from '../types/scan';
import { CATEGORY_LABELS, CategoryBadge, SeverityBadge } from './Badges';

export function RulesCatalog({ rules }: { rules: RuleInfo[] }) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<Category | 'ALL'>('ALL');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules.filter((r) => {
      if (category !== 'ALL' && r.category !== category) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q) ||
        r.keywords.some((kw) => kw.toLowerCase().includes(q))
      );
    });
  }, [rules, query, category]);

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-neutral-100 flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-emerald-400" />
            Built-In Detection Rules ({rules.length})
          </h2>
          <p className="text-xs text-neutral-400 mt-0.5">
            All rules run in linear-time Go RE2 with keyword prefiltering, length-adaptive Shannon
            entropy verification, or multi-line PEM state-machine analysis.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-neutral-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search rules or keywords..."
              className="rounded-lg bg-[#030304] border border-neutral-800 pl-8 pr-3 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value as Category | 'ALL')}
            className="rounded-lg bg-black border border-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-emerald-500"
          >
            <option value="ALL">All Categories</option>
            {(Object.keys(CATEGORY_LABELS) as Category[]).map((c) => (
              <option key={c} value={c}>
                {CATEGORY_LABELS[c]}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {filtered.map((rule) => (
          <div
            key={rule.id}
            className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 space-y-2.5 hover:border-neutral-700 transition"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-emerald-400">
                    {rule.id}
                  </span>
                  <SeverityBadge severity={rule.severity} />
                </div>
                <h3 className="text-sm font-semibold text-neutral-100 mt-1">{rule.name}</h3>
              </div>
              <CategoryBadge category={rule.category} />
            </div>

            <p className="text-xs text-neutral-400 leading-relaxed">{rule.description}</p>

            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="px-2 py-0.5 rounded bg-black border border-neutral-800 font-mono text-neutral-300">
                {rule.match_mode}
              </span>
              {rule.use_entropy && (
                <span className="px-2 py-0.5 rounded bg-violet-500/10 border border-violet-500/30 text-violet-300">
                  Adaptive Shannon Entropy
                </span>
              )}
            </div>

            {rule.keywords.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-1">
                {rule.keywords.slice(0, 8).map((kw) => (
                  <span
                    key={kw}
                    className="px-1.5 py-0.5 rounded bg-black text-[10px] font-mono text-neutral-400 border border-neutral-800/90"
                  >
                    {kw}
                  </span>
                ))}
                {rule.keywords.length > 8 && (
                  <span className="text-[10px] text-neutral-500 self-center">
                    +{rule.keywords.length - 8} more
                  </span>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
