"use client";

import { extraMaskHeaders } from "@/lib/waf/log-privacy";
import type { RouteConfig } from "@/lib/waf/route-input";
import type { AppHeaderOps, AppIpAcl, AppLogConfig, AppMaintenance } from "@/lib/waf/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Plus, Trash2 } from "lucide-react";
import type { Messages } from "@/lib/i18n/zh-CN";
import { useI18n } from "@/lib/i18n";
import type { AppFieldProps } from "./app-feedback";

// ---------- 状态类型 ----------

export type RouteItem = RouteConfig & { rewrite_prefix: string };

export interface BasicAuthUser {
  username: string;
  password: string;
}

export interface AccessFormState {
  routes: RouteItem[];
  baEnabled: boolean;
  baRealm: string;
  baUsers: BasicAuthUser[];
  aclAllow: string;
  aclDeny: string;
  mtEnabled: boolean;
  mtMessage: string;
  hoRequestSet: string;
  hoResponseSet: string;
  hoRequestRemove: string;
  hoResponseRemove: string;
  lcHeaders: "all" | "none" | "list";
  lcHeaderList: string;
  lcLogBody: boolean;
  lcMaskHeaders: string;
}

export const EMPTY_ACCESS_FORM: AccessFormState = {
  routes: [],
  baEnabled: false,
  baRealm: "Restricted",
  baUsers: [],
  aclAllow: "",
  aclDeny: "",
  mtEnabled: false,
  mtMessage: "",
  hoRequestSet: "",
  hoResponseSet: "",
  hoRequestRemove: "",
  hoResponseRemove: "",
  lcHeaders: "all",
  lcHeaderList: "",
  lcLogBody: false,
  lcMaskHeaders: "",
};

// ---------- 解析 / 序列化辅助 ----------

/** 非空行必须有唯一的头名，避免格式错误被当作清空。 */
function parseKvLines(text: string): { headers: Record<string, string> } | { row: number } {
  const headers: Record<string, string> = {};
  for (const [i, line] of text.split("\n").entries()) {
    if (!line.trim()) continue;
    const idx = line.indexOf(":");
    const key = line.slice(0, idx).trim().toLowerCase();
    if (idx <= 0 || !/^[a-z0-9-]{1,64}$/.test(key) || Object.hasOwn(headers, key)) return { row: i + 1 };
    headers[key] = line.slice(idx + 1).trim();
  }
  return { headers };
}

export function kvToLines(map: Record<string, string> | null | undefined): string {
  if (!map) return "";
  return Object.entries(map)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

/** 逗号/换行分隔 → 数组 */
export function parseListInput(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface AppAccess {
  basic_auth?: { enabled: boolean; realm: string; users: { username: string }[] } | null;
  ip_acl?: AppIpAcl | null;
  maintenance?: AppMaintenance | null;
  header_ops?: AppHeaderOps | null;
  log_config?: AppLogConfig | null;
}

/** 从应用数据回填访问配置表单 */
export function accessFormFromApp(app: AppAccess & { routes?: RouteConfig[] }): AccessFormState {
  return {
    routes: (app.routes ?? []).map((r) => ({
      path_prefix: r.path_prefix,
      upstream_url: r.upstream_url,
      rewrite_prefix: r.rewrite_prefix ?? "",
      priority: r.priority,
      enabled: r.enabled,
    })),
    baEnabled: app.basic_auth?.enabled ?? false,
    baRealm: app.basic_auth?.realm ?? "Restricted",
    baUsers: (app.basic_auth?.users ?? []).map((u) => ({ username: u.username, password: "" })),
    aclAllow: (app.ip_acl?.allow ?? []).join("\n"),
    aclDeny: (app.ip_acl?.deny ?? []).join("\n"),
    mtEnabled: app.maintenance?.enabled ?? false,
    mtMessage: app.maintenance?.message ?? "",
    hoRequestSet: kvToLines(app.header_ops?.request_set),
    hoResponseSet: kvToLines(app.header_ops?.response_set),
    hoRequestRemove: (app.header_ops?.request_remove ?? []).join(", "),
    hoResponseRemove: (app.header_ops?.response_remove ?? []).join(", "),
    lcHeaders: app.log_config?.headers ?? "all",
    lcHeaderList: (app.log_config?.header_list ?? []).join(", "),
    lcLogBody: app.log_config?.log_body ?? false,
    lcMaskHeaders: extraMaskHeaders(app.log_config?.mask_headers ?? []).join(", "),
  };
}

interface AccessPayload {
  basic_auth: { enabled: boolean; realm: string; users: { username: string; password?: string }[] };
  ip_acl: Required<AppIpAcl>;
  maintenance: Required<AppMaintenance>;
  header_ops: Required<AppHeaderOps>;
  log_config: Required<AppLogConfig>;
}

type AccessError = { error: "requestHeaderInvalid" | "responseHeaderInvalid" | "basicUserInvalid"; row: number };

/** 五项配置独立替换。未编辑的配置块不随站点基本信息回写，路由由独立接口保存。 */
export function accessFormToPayload(state: AccessFormState, saved?: AccessFormState): Partial<AccessPayload> | AccessError {
  const changed = (...keys: (keyof AccessFormState)[]) =>
    !saved || keys.some(key => state[key] !== saved[key]);
  const patch: Partial<AccessPayload> = {};

  const usersChanged = !saved || state.baUsers.length !== saved.baUsers.length || state.baUsers.some((user, i) =>
    user.username !== saved.baUsers[i].username || user.password !== saved.baUsers[i].password);
  if (usersChanged || changed("baEnabled", "baRealm")) {
    const missing = state.baUsers.findIndex(user => !user.username.trim() && (state.baEnabled || user.password));
    if (missing >= 0) return { error: "basicUserInvalid", row: missing + 1 };
    patch.basic_auth = {
      enabled: state.baEnabled,
      realm: state.baRealm.trim() || "Restricted",
      users: state.baUsers
        .filter((u) => u.username.trim())
        .map((u) => ({ username: u.username.trim(), ...(u.password ? { password: u.password } : {}) })),
    };
  }
  if (changed("aclAllow", "aclDeny")) {
    patch.ip_acl = { allow: parseListInput(state.aclAllow), deny: parseListInput(state.aclDeny) };
  }
  if (changed("mtEnabled", "mtMessage")) {
    patch.maintenance = {
      enabled: state.mtEnabled,
      message: state.mtMessage.trim() || "系统维护中，请稍后重试",
    };
  }
  if (changed("hoRequestSet", "hoResponseSet", "hoRequestRemove", "hoResponseRemove")) {
    const request = parseKvLines(state.hoRequestSet);
    if ("row" in request) return { error: "requestHeaderInvalid", row: request.row };
    const response = parseKvLines(state.hoResponseSet);
    if ("row" in response) return { error: "responseHeaderInvalid", row: response.row };
    patch.header_ops = {
      request_set: request.headers,
      response_set: response.headers,
      request_remove: parseListInput(state.hoRequestRemove).map((h) => h.toLowerCase()),
      response_remove: parseListInput(state.hoResponseRemove).map((h) => h.toLowerCase()),
    };
  }
  if (changed("lcHeaders", "lcHeaderList", "lcLogBody", "lcMaskHeaders")) {
    patch.log_config = {
      headers: state.lcHeaders,
      header_list: parseListInput(state.lcHeaderList).map((h) => h.toLowerCase()),
      log_body: state.lcLogBody,
      mask_headers: extraMaskHeaders(parseListInput(state.lcMaskHeaders)),
    };
  }
  return patch;
}

// ---------- 表单组件 ----------

interface Props {
  state: AccessFormState;
  onChange: (next: AccessFormState) => void;
  t: Messages;
  field: AppFieldProps;
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
      {children}
    </div>
  );
}

const inputCls = "border-input bg-raised text-[13px]";
const monoCls = "border-input bg-raised font-mono text-[12px]";

export function AccessRoutesTab({ state, onChange, t, field }: Props) {
  const { fmt } = useI18n();
  const a = t.apps;
  const setRoute = (idx: number, patch: Partial<RouteItem>) => {
    const routes = state.routes.map((r, i) => (i === idx ? { ...r, ...patch } : r));
    onChange({ ...state, routes });
  };
  return (
    <div className="space-y-3">
      <SectionTitle>{a.routesTitle}</SectionTitle>
      <p className="text-[11px] text-muted-foreground">{a.routesHint}</p>
      {state.routes.length === 0 && (
        <div className="rounded-md border border-dashed border-line px-3 py-4 text-center text-[12px] text-muted-foreground">
          {a.routesEmpty}
        </div>
      )}
      {state.routes.map((route, idx) => (
        <div key={idx} className="space-y-2 rounded-md border border-line p-3">
          <SectionTitle>{fmt(a.routeNumber, { row: idx + 1 })}</SectionTitle>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_72px_60px_32px]">
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routePathPrefix}</Label>
              <Input
                {...field("routePathPrefix", idx + 1)}
                value={route.path_prefix}
                onChange={(e) => setRoute(idx, { path_prefix: e.target.value })}
                placeholder="/api"
                className={monoCls}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routePriority}</Label>
              <Input
                type="number"
                {...field("routePriority", idx + 1)}
                value={route.priority}
                onChange={(e) => setRoute(idx, { priority: Number(e.target.value) || 0 })}
                className={monoCls}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routeEnabled}</Label>
              <div className="flex h-9 items-center">
                <Switch
                  {...field("routeEnabled", idx + 1)}
                  checked={route.enabled}
                  onCheckedChange={(v) => setRoute(idx, { enabled: v })}
                />
              </div>
            </div>
            <div className="space-y-1">
              <div className="hidden h-4 sm:block" aria-hidden />
              <Button
                variant="ghost"
                size="icon"
                className="h-9 w-8 text-muted-foreground hover:text-destructive"
                aria-label={fmt(a.routeDelete, { row: idx + 1 })}
                onClick={() => onChange({ ...state, routes: state.routes.filter((_, i) => i !== idx) })}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routeUpstream}</Label>
              <Input
                {...field("routeUpstream", idx + 1)}
                value={route.upstream_url}
                onChange={(e) => setRoute(idx, { upstream_url: e.target.value })}
                placeholder="http://127.0.0.1:8081"
                className={monoCls}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routeRewrite}</Label>
              <Input
                {...field("routeRewrite", idx + 1)}
                value={route.rewrite_prefix}
                onChange={(e) => setRoute(idx, { rewrite_prefix: e.target.value })}
                placeholder={a.routeRewritePlaceholder}
                className={monoCls}
              />
            </div>
          </div>
        </div>
      ))}
      <Button
        variant="outline"
        size="sm"
        className="border-line bg-transparent"
        onClick={() =>
          onChange({
            ...state,
            routes: [
              ...state.routes,
              { path_prefix: "/", upstream_url: "", rewrite_prefix: "", priority: 0, enabled: true },
            ],
          })
        }
      >
        <Plus className="mr-1 h-3.5 w-3.5" />
        {a.routeAdd}
      </Button>
    </div>
  );
}

export function AccessControlTab({ state, saved, onChange, t, field }: Props & { saved?: AccessFormState }) {
  const { fmt } = useI18n();
  const a = t.apps;
  return (
    <div className="space-y-4">
      {/* Basic Auth */}
      <div className="space-y-3 rounded-md border border-line p-3">
        <div className="flex items-center justify-between">
          <SectionTitle>{a.baTitle}</SectionTitle>
          <Switch {...field("baTitle")} checked={state.baEnabled} onCheckedChange={(v) => onChange({ ...state, baEnabled: v })} />
        </div>
        <p className="text-[11px] text-muted-foreground">{a.baHint}</p>
        {(state.baEnabled || state.baUsers.length > 0 || state.baRealm !== (saved?.baRealm ?? "Restricted")) && (
          <>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">{a.baRealm}</Label>
              <Input
                {...field("baRealm")}
                value={state.baRealm}
                onChange={(e) => onChange({ ...state, baRealm: e.target.value })}
                placeholder="Restricted"
                className={inputCls}
              />
            </div>
            <div className="space-y-2">
              <Label className="text-[12px] text-muted-foreground">{a.baUsers}</Label>
              <p className="text-[11px] text-muted-foreground">{a.baUsersHint}</p>
              {state.baUsers.map((user, idx) => (
                <div key={idx} className="grid grid-cols-[minmax(0,1fr)_32px] items-end gap-2 sm:grid-cols-[1fr_1fr_32px]">
                  <div className="col-span-full text-[11px] font-medium text-muted-foreground">{fmt(a.userNumber, { row: idx + 1 })}</div>
                  <label className="col-span-full min-w-0 space-y-1 text-[11px] text-muted-foreground sm:col-auto">
                    <span>{a.baUsername}</span>
                    <Input
                      {...field("baUsername", idx + 1)}
                      value={user.username}
                      onChange={(e) =>
                        onChange({
                          ...state,
                          baUsers: state.baUsers.map((u, i) =>
                            i === idx ? { ...u, username: e.target.value } : u
                          ),
                        })
                      }
                      placeholder={a.baUsername}
                      className={monoCls}
                    />
                  </label>
                  <label className="min-w-0 space-y-1 text-[11px] text-muted-foreground">
                    <span>{a.baPassword}</span>
                    <Input
                      type="password"
                      {...field("baPassword", idx + 1)}
                      value={user.password}
                      onChange={(e) =>
                        onChange({
                          ...state,
                          baUsers: state.baUsers.map((u, i) =>
                            i === idx ? { ...u, password: e.target.value } : u
                          ),
                        })
                      }
                      placeholder={saved?.baUsers.some(u => u.username === user.username.trim()) ? a.baPasswordPlaceholder : a.baPasswordNew}
                      className={monoCls}
                    />
                  </label>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-9 w-8 text-muted-foreground hover:text-destructive"
                    aria-label={fmt(a.userDelete, { row: idx + 1 })}
                    onClick={() =>
                      onChange({ ...state, baUsers: state.baUsers.filter((_, i) => i !== idx) })
                    }
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
              <Button
                variant="outline"
                size="sm"
                className="border-line bg-transparent"
                {...field("baUserAdd")}
                onClick={() =>
                  onChange({ ...state, baUsers: [...state.baUsers, { username: "", password: "" }] })
                }
              >
                <Plus className="mr-1 h-3.5 w-3.5" />
                {a.baUserAdd}
              </Button>
            </div>
          </>
        )}
      </div>

      {/* IP ACL */}
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.aclTitle}</SectionTitle>
        <p className="text-[11px] text-muted-foreground">{a.aclHint}</p>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{a.aclAllow}</Label>
            <Textarea
              {...field("aclAllow")}
              value={state.aclAllow}
              onChange={(e) => onChange({ ...state, aclAllow: e.target.value })}
              placeholder={"203.0.113.10\n10.0.0.0/8"}
              rows={3}
              className={monoCls}
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{a.aclDeny}</Label>
            <Textarea
              {...field("aclDeny")}
              value={state.aclDeny}
              onChange={(e) => onChange({ ...state, aclDeny: e.target.value })}
              placeholder={"198.51.100.0/24"}
              rows={3}
              className={monoCls}
            />
          </div>
        </div>
      </div>

      {/* 维护模式 */}
      <div className="space-y-3 rounded-md border border-line p-3">
        <div className="flex items-center justify-between">
          <SectionTitle>{a.mtTitle}</SectionTitle>
          <Switch {...field("mtTitle")} checked={state.mtEnabled} onCheckedChange={(v) => onChange({ ...state, mtEnabled: v })} />
        </div>
        <p className="text-[11px] text-muted-foreground">{a.mtHint}</p>
        {state.mtEnabled && (
          <Textarea
            {...field("mtMessage")}
            value={state.mtMessage}
            onChange={(e) => onChange({ ...state, mtMessage: e.target.value })}
            placeholder={a.mtMessagePlaceholder}
            rows={2}
            className={inputCls}
          />
        )}
      </div>
    </div>
  );
}

export function AccessHeadersTab({ state, onChange, t, field }: Props) {
  const a = t.apps;
  return (
    <div className="space-y-4">
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.hoRequestTitle}</SectionTitle>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoRequestSet}</Label>
          <Textarea
            {...field("hoRequestSet")}
            value={state.hoRequestSet}
            onChange={(e) => onChange({ ...state, hoRequestSet: e.target.value })}
            placeholder={"x-custom-flag: 1\nx-app: demo"}
            rows={3}
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.hoKvHint}</p>
        </div>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoRequestRemove}</Label>
          <Input
            {...field("hoRequestRemove")}
            value={state.hoRequestRemove}
            onChange={(e) => onChange({ ...state, hoRequestRemove: e.target.value })}
            placeholder={a.hoRemovePlaceholder}
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.hoRemoveHint}</p>
        </div>
      </div>
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.hoResponseTitle}</SectionTitle>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoResponseSet}</Label>
          <Textarea
            {...field("hoResponseSet")}
            value={state.hoResponseSet}
            onChange={(e) => onChange({ ...state, hoResponseSet: e.target.value })}
            placeholder={"x-frame-options: SAMEORIGIN\nx-content-type-options: nosniff"}
            rows={3}
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.hoKvHint}</p>
        </div>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoResponseRemove}</Label>
          <Input
            {...field("hoResponseRemove")}
            value={state.hoResponseRemove}
            onChange={(e) => onChange({ ...state, hoResponseRemove: e.target.value })}
            placeholder={a.hoRemovePlaceholder}
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.hoRemoveHint}</p>
        </div>
      </div>
    </div>
  );
}

export function AccessLoggingTab({ state, onChange, t, field }: Props) {
  const a = t.apps;
  return (
    <div className="space-y-4">
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.lcTitle}</SectionTitle>
        <p className="text-[11px] text-muted-foreground">{a.lcHint}</p>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.lcHeaders}</Label>
          <Select
            value={state.lcHeaders}
            onValueChange={(v) => onChange({ ...state, lcHeaders: v as AccessFormState["lcHeaders"] })}
          >
            <SelectTrigger {...field("lcHeaders")} className={inputCls}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="all">{a.lcHeadersAll}</SelectItem>
              <SelectItem value="list">{a.lcHeadersList}</SelectItem>
              <SelectItem value="none">{a.lcHeadersNone}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {(state.lcHeaders === "list" || state.lcHeaderList.trim() !== "") && (
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{a.lcHeaderList}</Label>
            <Input
              {...field("lcHeaderList")}
              value={state.lcHeaderList}
              onChange={(e) => onChange({ ...state, lcHeaderList: e.target.value })}
              placeholder="user-agent, referer, x-forwarded-for"
              className={monoCls}
            />
            <p className="text-[11px] text-muted-foreground">{a.lcHeaderHint}</p>
          </div>
        )}
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.lcMask}</Label>
          <Input
            {...field("lcMask")}
            value={state.lcMaskHeaders}
            onChange={(e) => onChange({ ...state, lcMaskHeaders: e.target.value })}
            placeholder={a.lcMaskPlaceholder}
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.lcMaskHint}</p>
        </div>
        <div className="flex items-center justify-between rounded-md border border-line bg-raised px-3 py-2">
          <div className="space-y-0.5">
            <div className="text-[13px] font-medium">{a.lcLogBody}</div>
            <div className="text-[11px] text-muted-foreground">{a.lcLogBodyHint}</div>
          </div>
          <Switch {...field("lcLogBody")} checked={state.lcLogBody} onCheckedChange={(v) => onChange({ ...state, lcLogBody: v })} />
        </div>
      </div>
    </div>
  );
}
