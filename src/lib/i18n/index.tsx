"use client";

import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { zhCN, type Messages } from "./zh-CN";
import { enUS } from "./en-US";

export type Lang = "zh-CN" | "en-US";

const STORAGE_KEY = "neoaiwaf-lang";
const PACKS: Record<Lang, Messages> = { "zh-CN": zhCN, "en-US": enUS };

export const LANG_OPTIONS: Array<{ value: Lang; label: string }> = [
  { value: "zh-CN", label: "简体中文" },
  { value: "en-US", label: "English" },
];

interface I18nContextValue {
  lang: Lang;
  /** 语言包对象（类型安全，key 与 zh-CN 同构） */
  t: Messages;
  setLang: (lang: Lang) => void;
  /** 模板占位替换：fmt(t.apps.disabledToast, { name }) → "已停用「x」" */
  fmt: (template: string, vars: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  // SSR/首帧固定 zh-CN，挂载后读 localStorage，避免 hydration mismatch
  const [lang, setLangState] = useState<Lang>("zh-CN");

  useEffect(() => {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "en-US" || saved === "zh-CN") setLangState(saved);
  }, []);

  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    window.localStorage.setItem(STORAGE_KEY, next);
    document.documentElement.lang = next;
  }, []);

  const fmt = useCallback((template: string, vars: Record<string, string | number>) => {
    return template.replace(/\{(\w+)\}/g, (_, k: string) =>
      k in vars ? String(vars[k]) : `{${k}}`
    );
  }, []);

  return (
    <I18nContext.Provider value={{ lang, t: PACKS[lang], setLang, fmt }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n 必须在 I18nProvider 内使用");
  return ctx;
}
