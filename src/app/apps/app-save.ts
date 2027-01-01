import { appFieldIssue } from "@/lib/waf/app-config";
import { appIssueField, type AppIssue } from "@/lib/waf/app-issues";
import { extraMaskHeaders } from "@/lib/waf/log-privacy";
import { parseRouteUpdate } from "@/lib/waf/route-input";
import { accessFormToPayload, parseListInput, type AccessFormState } from "./app-access-form";

export const EMPTY_FORM = {
  name: "",
  slug: "",
  domain: "",
  upstream_url: "",
  description: "",
  mode: "protection" as "protection" | "detection",
  rule_set_id: "" as string,
  real_ip_header: "remote" as "remote" | "x-forwarded-for" | "x-real-ip" | "custom",
  real_ip_custom_header: "",
  ws_enabled: false,
  host_mode: "origin" as "origin" | "upstream" | "custom",
  custom_host: "",
  upstream_timeout_sec: 30,
  max_body_kb: 1024,
  tls_enabled: false,
  tls_cert: "",
  tls_key: "",
};

export interface AppSnapshot {
  form: typeof EMPTY_FORM;
  access: AccessFormState;
  routeVersion?: string;
}

/** 服务端序号基于提交后的对象和列表。定位时还原编辑框里的空行、去重项和默认脱敏项。 */
export function locateAppIssue(issue: AppIssue, access: AccessFormState): AppIssue {
  if (!issue.row) return issue;
  let row: number | undefined;
  const field = appIssueField(issue);
  switch (field) {
    case "hoRequestSet":
    case "hoResponseSet": {
      const text = access[field];
      const lines: Record<string, number> = {};
      text.split("\n").forEach((line, i) => {
        if (line.trim()) lines[line.split(":", 1)[0].trim().toLowerCase()] = i + 1;
      });
      row = Object.values(lines)[issue.row - 1];
      break;
    }
    case "baUsername":
    case "baPassword": {
      const submitted = access.baUsers.flatMap((user, i) => user.username.trim() ? [i + 1] : []);
      row = submitted[issue.row - 1];
      break;
    }
    case "lcMask": {
      const names = parseListInput(access.lcMaskHeaders).map(s => s.toLowerCase());
      row = names.indexOf(extraMaskHeaders(names)[issue.row - 1]) + 1;
      break;
    }
  }
  return row ? { ...issue, row } : issue;
}

function appPayload(form: AppSnapshot["form"]) {
  return {
    name: form.name,
    slug: form.slug,
    domain: form.domain.trim() || null,
    upstream_url: form.upstream_url,
    description: form.description || null,
    mode: form.mode,
    rule_set_id: form.rule_set_id || null,
    real_ip_header: form.real_ip_header,
    real_ip_custom_header: form.real_ip_header === "custom" ? form.real_ip_custom_header.trim() : null,
    ws_enabled: form.ws_enabled,
    host_mode: form.host_mode,
    custom_host: form.host_mode === "custom" ? form.custom_host.trim() : null,
    upstream_timeout_sec: form.upstream_timeout_sec,
    max_body_kb: form.max_body_kb,
    tls_enabled: form.tls_enabled,
    tls_cert: form.tls_enabled ? form.tls_cert.trim() || undefined : undefined,
    tls_key: form.tls_enabled ? form.tls_key.trim() || undefined : undefined,
  };
}

/** 路由全量替换与应用 PATCH 分开构造，先检查两份请求，再发起写入。 */
export function prepareAppSave(current: AppSnapshot, saved: AppSnapshot | null, canSaveRoutes: boolean) {
  const payload: Partial<ReturnType<typeof appPayload>> = appPayload(current.form);
  if (saved) {
    const previous = appPayload(saved.form);
    for (const key of Object.keys(payload) as (keyof typeof payload)[]) {
      if (payload[key] === previous[key]) delete payload[key];
    }
  }
  const error = appFieldIssue(payload);
  if (error) return { error };

  const { routes } = current.access;
  const changed = canSaveRoutes && JSON.stringify(routes) !== JSON.stringify(saved?.access.routes ?? []);
  const routeUpdate = changed ? parseRouteUpdate({
    items: routes, expected_version: saved ? saved.routeVersion : "empty",
  }) : null;
  if (routeUpdate && "error" in routeUpdate) return routeUpdate;

  const access = accessFormToPayload(current.access, saved?.access);
  if ("error" in access) return access;
  return { payload: { ...payload, ...access }, routeUpdate };
}

/** 应用已保存、路由尚未成功时，只保留待重试的改动。 */
export function savedAppSnapshot(current: AppSnapshot, previous: AppSnapshot | null): AppSnapshot {
  return {
    form: { ...current.form, tls_cert: "", tls_key: "" },
    routeVersion: previous ? previous.routeVersion : "empty",
    access: {
      ...current.access,
      baUsers: current.access.baUsers.map(user => ({ username: user.username, password: "" })),
      routes: previous?.access.routes ?? [],
    },
  };
}
