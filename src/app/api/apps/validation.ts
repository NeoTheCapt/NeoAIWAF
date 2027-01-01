import { NextResponse } from "next/server";
import { fail } from "@/lib/api";
import { appIssueMessage, type AppIssue, type AppIssueCode } from "@/lib/waf/app-issues";

export function appIssueResponse(issue: AppIssue, status = 400) {
  return NextResponse.json({
    success: false, error: appIssueMessage(issue.error, issue.row), issue,
  }, { status });
}

/** 校验函数也供非 HTTP 调用方使用，保留中文错误并给表单附带定位信息。 */
export function appValidation() {
  let issue: AppIssue | undefined;
  return {
    report(error: AppIssueCode, row?: number) {
      issue = { error, row };
      return appIssueMessage(error, row);
    },
    reject(message: string) {
      return issue ? appIssueResponse(issue) : fail(message);
    },
  };
}

export function appDatabaseError(error: { code: string; message: string; details?: string | null }) {
  if (error.code === "23505") {
    const detail = `${error.message} ${error.details ?? ""}`;
    if (/protected_apps_domain_(?:uidx|key)|Key \(domain\)/i.test(detail)) return appIssueResponse({ error: "domainTaken" });
    if (/protected_apps_slug_(?:uidx|key)|Key \(slug\)/i.test(detail)) return appIssueResponse({ error: "slugTaken" });
    return fail("应用配置与已有记录冲突，请刷新应用列表后重试", 409);
  }
  return fail("应用配置写入失败，请稍后重试", 500);
}
