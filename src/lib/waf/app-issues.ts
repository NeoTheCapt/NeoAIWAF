import { formatMessage } from "@/lib/i18n/format";
import { zhCN, type Messages } from "@/lib/i18n/zh-CN";

type Labels = Messages["apps"];
type TabLabel = "tabBasic" | "tabRoutes" | "tabAccess" | "tabHeaders" | "tabLog";
type Position = "routeNumber" | "userNumber" | "lineNumber" | "itemNumber";
type Target = readonly [TabLabel, Exclude<keyof Labels, "validation">, keyof Labels["validation"], Position?];

// 同一个字段名用于表单标签、错误提示和定位。列表序号从 1 开始。
const targets = {
  modeInvalid: ["tabBasic", "fieldMode", "optionInvalid"],
  descriptionInvalid: ["tabBasic", "fieldDescription", "textInvalid"],
  realIpSourceInvalid: ["tabBasic", "realIpHeader", "optionInvalid"],
  hostModeInvalid: ["tabBasic", "hostMode", "optionInvalid"],
  wsEnabledInvalid: ["tabBasic", "wsEnabled", "toggleInvalid"],
  tlsEnabledInvalid: ["tabBasic", "sectionTls", "toggleInvalid"],
  basicAuthInvalid: ["tabAccess", "baTitle", "groupInvalid"],
  basicEnabledInvalid: ["tabAccess", "baTitle", "toggleInvalid"],
  basicUsersInvalid: ["tabAccess", "baUsers", "groupInvalid"],
  aclInvalid: ["tabAccess", "aclTitle", "groupInvalid"],
  maintenanceInvalid: ["tabAccess", "mtTitle", "groupInvalid"],
  maintenanceEnabledInvalid: ["tabAccess", "mtTitle", "toggleInvalid"],
  maintenanceMessageInvalid: ["tabAccess", "mtMessage", "textInvalid"],
  headerOpsInvalid: ["tabHeaders", "tabHeaders", "groupInvalid"],
  logConfigInvalid: ["tabLog", "lcTitle", "groupInvalid"],
  logModeInvalid: ["tabLog", "lcHeaders", "optionInvalid"],
  logBodyInvalid: ["tabLog", "lcLogBody", "toggleInvalid"],
  nameRequired: ["tabBasic", "fieldName", "nameRequired"],
  nameInvalid: ["tabBasic", "fieldName", "nameInvalid"],
  slugRequired: ["tabBasic", "fieldSlug", "slugRequired"],
  slugInvalid: ["tabBasic", "fieldSlug", "slugInvalid"],
  slugTaken: ["tabBasic", "fieldSlug", "slugTaken"],
  domainInvalid: ["tabBasic", "fieldDomain", "domainInvalid"],
  domainTaken: ["tabBasic", "fieldDomain", "domainTaken"],
  upstreamRequired: ["tabBasic", "fieldUpstream", "upstreamRequired"],
  upstreamInvalid: ["tabBasic", "fieldUpstream", "upstreamInvalid"],
  realIpInvalid: ["tabBasic", "realIpCustomHeader", "realIpInvalid"],
  customHostRequired: ["tabBasic", "hostCustom", "customHostRequired"],
  realIpRequired: ["tabBasic", "realIpCustomHeader", "realIpRequired"],
  tlsDisabled: ["tabBasic", "sectionTls", "tlsDisabled"],
  customHostInvalid: ["tabBasic", "hostCustom", "customHostInvalid"],
  timeoutInvalid: ["tabBasic", "timeoutSec", "timeoutInvalid"],
  bodyLimitInvalid: ["tabBasic", "maxBodyKb", "bodyLimitInvalid"],
  tlsCertRequired: ["tabBasic", "tlsCert", "tlsCertRequired"],
  tlsKeyRequired: ["tabBasic", "tlsKey", "tlsKeyRequired"],
  tlsInvalid: ["tabBasic", "tlsCert", "tlsInvalid"],
  tlsKeyInvalid: ["tabBasic", "tlsKey", "tlsKeyInvalid"],
  ruleSetInvalid: ["tabBasic", "fieldRuleset", "ruleSetInvalid"],
  routesPayloadInvalid: ["tabRoutes", "routesTitle", "routesPayloadInvalid"],
  routesVersionInvalid: ["tabRoutes", "routesTitle", "routesVersionInvalid"],
  routesConflict: ["tabRoutes", "routesTitle", "routesConflict"],
  routesUncertain: ["tabRoutes", "routesTitle", "routesUncertain"],
  routesTooMany: ["tabRoutes", "routesTitle", "routesTooMany"],
  routeInvalid: ["tabRoutes", "routesTitle", "routeInvalid", "routeNumber"],
  routeEnabledInvalid: ["tabRoutes", "routeEnabled", "routeEnabledInvalid", "routeNumber"],
  routePathInvalid: ["tabRoutes", "routePathPrefix", "routePathInvalid", "routeNumber"],
  routeUpstreamInvalid: ["tabRoutes", "routeUpstream", "routeUpstreamInvalid", "routeNumber"],
  routeRewriteInvalid: ["tabRoutes", "routeRewrite", "routeRewriteInvalid", "routeNumber"],
  routePriorityInvalid: ["tabRoutes", "routePriority", "routePriorityInvalid", "routeNumber"],
  basicRealmInvalid: ["tabAccess", "baRealm", "basicRealmInvalid"],
  basicUsersRequired: ["tabAccess", "baUserAdd", "basicUsersRequired"],
  basicUserInvalid: ["tabAccess", "baUsername", "basicUserInvalid", "userNumber"],
  basicNameInvalid: ["tabAccess", "baUsername", "basicNameInvalid", "userNumber"],
  basicUserDuplicate: ["tabAccess", "baUsername", "basicUserDuplicate", "userNumber"],
  basicPasswordRequired: ["tabAccess", "baPassword", "basicPasswordRequired", "userNumber"],
  basicPasswordShort: ["tabAccess", "baPassword", "basicPasswordShort", "userNumber"],
  allowIpInvalid: ["tabAccess", "aclAllow", "allowIpInvalid", "itemNumber"],
  denyIpInvalid: ["tabAccess", "aclDeny", "allowIpInvalid", "itemNumber"],
  allowLimit: ["tabAccess", "aclAllow", "allowLimit"],
  denyLimit: ["tabAccess", "aclDeny", "allowLimit"],
  requestHeaderInvalid: ["tabHeaders", "hoRequestSet", "requestHeaderInvalid", "lineNumber"],
  responseHeaderInvalid: ["tabHeaders", "hoResponseSet", "requestHeaderInvalid", "lineNumber"],
  requestRemoveInvalid: ["tabHeaders", "hoRequestRemove", "requestRemoveInvalid", "itemNumber"],
  responseRemoveInvalid: ["tabHeaders", "hoResponseRemove", "requestRemoveInvalid", "itemNumber"],
  requestSetProtected: ["tabHeaders", "hoRequestSet", "requestSetProtected", "lineNumber"],
  responseSetProtected: ["tabHeaders", "hoResponseSet", "requestSetProtected", "lineNumber"],
  requestRemoveProtected: ["tabHeaders", "hoRequestRemove", "requestSetProtected", "itemNumber"],
  responseRemoveProtected: ["tabHeaders", "hoResponseRemove", "requestSetProtected", "itemNumber"],
  requestValueInvalid: ["tabHeaders", "hoRequestSet", "requestValueInvalid", "lineNumber"],
  responseValueInvalid: ["tabHeaders", "hoResponseSet", "requestValueInvalid", "lineNumber"],
  requestSetLimit: ["tabHeaders", "hoRequestSet", "requestSetLimit"],
  responseSetLimit: ["tabHeaders", "hoResponseSet", "requestSetLimit"],
  requestRemoveLimit: ["tabHeaders", "hoRequestRemove", "requestSetLimit"],
  responseRemoveLimit: ["tabHeaders", "hoResponseRemove", "requestSetLimit"],
  logListInvalid: ["tabLog", "lcHeaderList", "logListInvalid", "itemNumber"],
  logMaskInvalid: ["tabLog", "lcMask", "logListInvalid", "itemNumber"],
  logListLimit: ["tabLog", "lcHeaderList", "requestSetLimit"],
  logMaskLimit: ["tabLog", "lcMask", "requestSetLimit"],
} as const satisfies Record<string, Target>;

export type AppIssueCode = keyof typeof targets;
export type AppIssue = { error: AppIssueCode; row?: number };
export type AppField = (typeof targets)[AppIssueCode][1];

export function appIssueMessage(error: AppIssueCode, row?: number) {
  const issue = describeAppIssue(zhCN.apps, { error, row });
  return `${issue.path}　${issue.message}`;
}

export function appIssueField(issue: AppIssue): AppField {
  return targets[issue.error][1];
}

export function isAppIssue(issue: unknown): issue is AppIssue {
  return !!issue && typeof issue === "object" && "error" in issue && typeof issue.error === "string"
    && Object.hasOwn(targets, issue.error)
    && (!("row" in issue) || (typeof issue.row === "number" && Number.isSafeInteger(issue.row) && issue.row > 0));
}

export function describeAppIssue(a: Labels, issue: AppIssue) {
  const [tab, field, reason, position]: Target = targets[issue.error];
  const row = issue.row;
  const item = position && row ? formatMessage(a[position], { row }) : "";
  const repeated = position === "routeNumber" || position === "userNumber";
  const path = [a[tab], repeated && item, field !== tab && a[field], !repeated && item].filter(Boolean).join(" › ");
  return {
    tab, field, path, position,
    index: repeated ? row : undefined,
    message: a.validation[reason],
  };
}
