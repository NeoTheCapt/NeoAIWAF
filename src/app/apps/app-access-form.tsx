"use client";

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

// ---------- 状态类型 ----------

export interface RouteItem {
  path_prefix: string;
  upstream_url: string;
  rewrite_prefix: string;
  priority: number;
  enabled: boolean;
}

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
  lcMaskHeaders: "authorization, cookie, x-api-key",
};

// ---------- 解析 / 序列化辅助 ----------

/** 每行 `key: value` → 对象（忽略非法行） */
export function parseKvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (key && /^[a-z0-9-]+$/.test(key)) out[key] = value;
  }
  return out;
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

/** 从应用数据回填访问配置表单 */
export function accessFormFromApp(app: {
  basic_auth?: { enabled: boolean; realm: string; users: { username: string }[] } | null;
  ip_acl?: { allow: string[]; deny: string[] } | null;
  maintenance?: { enabled: boolean; message: string } | null;
  header_ops?: {
    request_set: Record<string, string>;
    response_set: Record<string, string>;
    request_remove: string[];
    response_remove: string[];
  } | null;
  log_config?: {
    headers: "all" | "none" | "list";
    header_list: string[];
    log_body: boolean;
    mask_headers: string[];
  } | null;
  routes?: RouteItem[];
}): AccessFormState {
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
    lcMaskHeaders: (app.log_config?.mask_headers ?? ["authorization", "cookie", "x-api-key"]).join(", "),
  };
}

/** 表单状态 → API payload 片段 */
export function accessFormToPayload(state: AccessFormState): Record<string, unknown> {
  return {
    basic_auth: {
      enabled: state.baEnabled,
      realm: state.baRealm.trim() || "Restricted",
      users: state.baUsers
        .filter((u) => u.username.trim())
        .map((u) => ({ username: u.username.trim(), ...(u.password ? { password: u.password } : {}) })),
    },
    ip_acl: { allow: parseListInput(state.aclAllow), deny: parseListInput(state.aclDeny) },
    maintenance: {
      enabled: state.mtEnabled,
      message: state.mtMessage.trim() || "系统维护中，请稍后重试",
    },
    header_ops: {
      request_set: parseKvLines(state.hoRequestSet),
      response_set: parseKvLines(state.hoResponseSet),
      request_remove: parseListInput(state.hoRequestRemove).map((h) => h.toLowerCase()),
      response_remove: parseListInput(state.hoResponseRemove).map((h) => h.toLowerCase()),
    },
    log_config: {
      headers: state.lcHeaders,
      header_list: parseListInput(state.lcHeaderList).map((h) => h.toLowerCase()),
      log_body: state.lcLogBody,
      mask_headers: parseListInput(state.lcMaskHeaders).map((h) => h.toLowerCase()),
    },
  };
}

// ---------- 表单组件 ----------

interface Props {
  state: AccessFormState;
  onChange: (next: AccessFormState) => void;
  t: Messages;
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

export function AccessRoutesTab({ state, onChange, t }: Props) {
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
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_72px_60px_32px]">
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routePathPrefix}</Label>
              <Input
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
                value={route.priority}
                onChange={(e) => setRoute(idx, { priority: Number(e.target.value) || 0 })}
                className={monoCls}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routeEnabled}</Label>
              <div className="flex h-9 items-center">
                <Switch
                  checked={route.enabled}
                  onCheckedChange={(v) => setRoute(idx, { enabled: v })}
                />
              </div>
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-transparent">.</Label>
              <Button
                variant="ghost"
                size="icon"
                className="h-9 w-8 text-muted-foreground hover:text-destructive"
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
                value={route.upstream_url}
                onChange={(e) => setRoute(idx, { upstream_url: e.target.value })}
                placeholder="http://127.0.0.1:8081"
                className={monoCls}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">{a.routeRewrite}</Label>
              <Input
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

export function AccessControlTab({ state, onChange, t }: Props) {
  const a = t.apps;
  return (
    <div className="space-y-4">
      {/* Basic Auth */}
      <div className="space-y-3 rounded-md border border-line p-3">
        <div className="flex items-center justify-between">
          <SectionTitle>{a.baTitle}</SectionTitle>
          <Switch checked={state.baEnabled} onCheckedChange={(v) => onChange({ ...state, baEnabled: v })} />
        </div>
        <p className="text-[11px] text-muted-foreground">{a.baHint}</p>
        {state.baEnabled && (
          <>
            <div className="space-y-1.5">
              <Label className="text-[12px] text-muted-foreground">{a.baRealm}</Label>
              <Input
                value={state.baRealm}
                onChange={(e) => onChange({ ...state, baRealm: e.target.value })}
                placeholder="Restricted"
                className={inputCls}
              />
            </div>
            <div className="space-y-2">
              <Label className="text-[12px] text-muted-foreground">{a.baUsers}</Label>
              {state.baUsers.map((user, idx) => (
                <div key={idx} className="grid grid-cols-[1fr_1fr_32px] items-center gap-2">
                  <Input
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
                  <Input
                    type="password"
                    value={user.password}
                    onChange={(e) =>
                      onChange({
                        ...state,
                        baUsers: state.baUsers.map((u, i) =>
                          i === idx ? { ...u, password: e.target.value } : u
                        ),
                      })
                    }
                    placeholder={a.baPasswordPlaceholder}
                    className={monoCls}
                  />
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-9 w-8 text-muted-foreground hover:text-destructive"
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
          <Switch checked={state.mtEnabled} onCheckedChange={(v) => onChange({ ...state, mtEnabled: v })} />
        </div>
        <p className="text-[11px] text-muted-foreground">{a.mtHint}</p>
        {state.mtEnabled && (
          <Textarea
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

export function AccessHeadersTab({ state, onChange, t }: Props) {
  const a = t.apps;
  return (
    <div className="space-y-4">
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.hoRequestTitle}</SectionTitle>
        <p className="text-[11px] text-muted-foreground">{a.hoKvHint}</p>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoSet}</Label>
          <Textarea
            value={state.hoRequestSet}
            onChange={(e) => onChange({ ...state, hoRequestSet: e.target.value })}
            placeholder={"x-custom-flag: 1\nx-custom-flag: 1"}
            rows={3}
            className={monoCls}
          />
        </div>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoRemove}</Label>
          <Input
            value={state.hoRequestRemove}
            onChange={(e) => onChange({ ...state, hoRequestRemove: e.target.value })}
            placeholder={a.hoRemovePlaceholder}
            className={monoCls}
          />
        </div>
      </div>
      <div className="space-y-3 rounded-md border border-line p-3">
        <SectionTitle>{a.hoResponseTitle}</SectionTitle>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoSet}</Label>
          <Textarea
            value={state.hoResponseSet}
            onChange={(e) => onChange({ ...state, hoResponseSet: e.target.value })}
            placeholder={"x-frame-options: SAMEORIGIN\nx-content-type-options: nosniff"}
            rows={3}
            className={monoCls}
          />
        </div>
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.hoRemove}</Label>
          <Input
            value={state.hoResponseRemove}
            onChange={(e) => onChange({ ...state, hoResponseRemove: e.target.value })}
            placeholder={a.hoRemovePlaceholder}
            className={monoCls}
          />
        </div>
      </div>
    </div>
  );
}

export function AccessLoggingTab({ state, onChange, t }: Props) {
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
            <SelectTrigger className={inputCls}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="all">{a.lcHeadersAll}</SelectItem>
              <SelectItem value="list">{a.lcHeadersList}</SelectItem>
              <SelectItem value="none">{a.lcHeadersNone}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {state.lcHeaders === "list" && (
          <div className="space-y-1.5">
            <Label className="text-[12px] text-muted-foreground">{a.lcHeaderList}</Label>
            <Input
              value={state.lcHeaderList}
              onChange={(e) => onChange({ ...state, lcHeaderList: e.target.value })}
              placeholder="user-agent, referer, x-forwarded-for"
              className={monoCls}
            />
          </div>
        )}
        <div className="space-y-1.5">
          <Label className="text-[12px] text-muted-foreground">{a.lcMask}</Label>
          <Input
            value={state.lcMaskHeaders}
            onChange={(e) => onChange({ ...state, lcMaskHeaders: e.target.value })}
            placeholder="authorization, cookie, x-api-key"
            className={monoCls}
          />
          <p className="text-[11px] text-muted-foreground">{a.lcMaskHint}</p>
        </div>
        <div className="flex items-center justify-between rounded-md border border-line bg-raised px-3 py-2">
          <div className="space-y-0.5">
            <div className="text-[13px] font-medium">{a.lcLogBody}</div>
            <div className="text-[11px] text-muted-foreground">{a.lcLogBodyHint}</div>
          </div>
          <Switch checked={state.lcLogBody} onCheckedChange={(v) => onChange({ ...state, lcLogBody: v })} />
        </div>
      </div>
    </div>
  );
}
