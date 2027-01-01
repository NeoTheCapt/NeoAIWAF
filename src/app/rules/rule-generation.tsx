"use client";

import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";

export interface Candidate {
  sec_rule: string;
  explanation: string;
  valid: boolean;
  error: string | null;
  saved?: boolean;
}

interface RuleDraft {
  description: string;
  intel: string;
  generating: boolean;
  candidates: Candidate[];
  saving: number | null;
  error?: string;
}

const empty: RuleDraft = { description: "", intel: "", generating: false, candidates: [], saving: null };

function useRuleWorkspace() {
  const [activeSetId, setActiveSetId] = useState<string | null>(null);
  const [drafts, setDrafts] = useState(new Map<string | null, RuleDraft>());
  const [revision, setRevision] = useState(0);
  const lifetime = useRef<AbortController | null>(null);
  const draft = drafts.get(activeSetId) ?? empty;
  // 输入草稿时只更新弹窗，避免每个字符都让整张规则表重绘。
  const target = useMemo(
    () => ({ activeSetId, setActiveSetId, revision, generating: draft.generating }),
    [activeSetId, revision, draft.generating],
  );

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  // 每次请求捕获发起时的规则集，返回后只更新该规则集的草稿。
  function update(patch: Partial<RuleDraft>) {
    setDrafts(prev => new Map(prev).set(activeSetId, { ...(prev.get(activeSetId) ?? empty), ...patch }));
  }

  return {
    target, draft,
    update,
    signal: () => lifetime.current?.signal,
    refresh: () => setRevision(n => n + 1),
  };
}

const RuleContext = createContext<ReturnType<typeof useRuleWorkspace> | null>(null);
const RuleTargetContext = createContext<ReturnType<typeof useRuleWorkspace>["target"] | null>(null);

export function RuleGenerationProvider({ children }: { children: React.ReactNode }) {
  const workspace = useRuleWorkspace();
  return (
    <RuleTargetContext.Provider value={workspace.target}>
      <RuleContext.Provider value={workspace}>{children}</RuleContext.Provider>
    </RuleTargetContext.Provider>
  );
}

export function useRuleTarget() {
  const target = useContext(RuleTargetContext);
  if (!target) throw new Error("useRuleTarget 必须在 RuleGenerationProvider 内使用");
  return target;
}

export function useRuleGeneration() {
  const workspace = useContext(RuleContext);
  if (!workspace) throw new Error("useRuleGeneration 必须在 RuleGenerationProvider 内使用");
  return workspace;
}
