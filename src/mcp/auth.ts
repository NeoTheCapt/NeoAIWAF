import { GoTrueClient } from "@supabase/supabase-js";
import { trustedBase, type Config, type Login } from "./config";
import type { ConsoleHttp } from "./http";
import { isRecord, McpError } from "./security";

export type Actor = { userId: string; role: "admin" | "analyst" };
export type Verified = { actor: Actor; session: string };

function activeActor(data: unknown): Actor {
  if (!isRecord(data) || data.status !== "active" || typeof data.userId !== "string"
    || !/^[a-zA-Z0-9_-]{1,128}$/.test(data.userId) || (data.role !== "admin" && data.role !== "analyst")) {
    throw new McpError("当前会话无效、账号已禁用或角色未知", 403);
  }
  return { userId: data.userId, role: data.role };
}

/** 一条 stdio 连接只能关联一个控制台用户。Supabase 仅管理本进程登录的会话。 */
export class ConsoleAuth {
  private owner?: string;
  private client?: GoTrueClient;
  private lastSession?: string;
  private loginAttempt?: Promise<GoTrueClient>;
  private readonly lifetime = new AbortController();
  get signal() { return this.lifetime.signal; }
  private get closed() { return this.signal.aborted; }

  constructor(private readonly config: Config, private readonly http: ConsoleHttp) {}

  private async login(credentials: Extract<Login, { mode: "password" }>): Promise<GoTrueClient> {
    const signal = AbortSignal.any([this.signal, AbortSignal.timeout(30_000)]);
    const info = await this.http.json({ method: "GET", path: "/supabase-config" }, undefined, signal)
      .catch(error => {
        // 此时尚未提交凭据。配置服务恢复后允许下次调用重新读取，实际登录被拒绝则仍需重连。
        this.loginAttempt = undefined;
        throw error;
      });
    if (this.closed) throw new McpError("已退出登录，请重新连接", 401);
    if (!isRecord(info) || typeof info.url !== "string" || typeof info.anonKey !== "string" || !info.anonKey
      || trustedBase(info.url, "控制台的 Supabase 地址") !== credentials.authUrl) {
      throw new McpError("身份服务与预配置的 NEOAIWAF_SUPABASE_URL 不匹配，已取消登录");
    }

    const apikey = this.http.redactor.protect(info.anonKey);
    const client = new GoTrueClient({
      url: credentials.authUrl + "/auth/v1",
      headers: { apikey, Authorization: "Bearer " + apikey },
      persistSession: false, detectSessionInUrl: false, autoRefreshToken: false, debug: false,
      fetch: async (input, init) => {
        const url = new URL(input instanceof Request ? input.url : input.toString());
        if (!url.href.startsWith(credentials.authUrl + "/auth/v1/")) throw new McpError("身份服务地址无效");
        // 断连时终止在途登录及刷新，仍允许本进程发起本地退出。
        const signingOut = url.pathname.endsWith("/logout");
        const signals = [AbortSignal.timeout(signingOut ? 2_000 : 15_000)];
        if (!signingOut) signals.push(this.signal);
        if (init?.signal) signals.push(init.signal);
        return this.http.fetcher(input, {
          ...init, signal: AbortSignal.any(signals),
          redirect: "error", credentials: "omit", cache: "no-store",
        });
      },
    });
    const { data, error } = await client.signInWithPassword({
      email: credentials.email,
      password: this.http.redactor.protect(credentials.password),
    });
    if (error || !data.session) {
      if (error?.status === 400 || error?.status === 401) {
        await this.http.json({
          method: "POST", path: "/auth/event", body: { event: "login_failed", email: credentials.email },
        }, undefined, signal).catch(() => undefined);
      }
      throw new McpError("登录失败，请核对账号、身份服务和登录配置后重新连接");
    }
    try {
      const profile = await this.http.json({ method: "POST", path: "/auth/session" }, data.session.access_token, signal);
      const actor = activeActor(profile);
      if (actor.userId !== data.user.id) throw new McpError("登录用户身份不一致");
      this.owner = actor.userId;
      this.client = client;
      this.lastSession = data.session.access_token;
      return client;
    } catch (err) {
      await client.signOut({ scope: "local" }).catch(() => undefined);
      throw err;
    }
  }

  private async getSession(): Promise<string> {
    if (this.closed) throw new McpError("已退出登录，请重新连接", 401);
    const credentials = this.config.login;
    if (credentials.mode === "session") return credentials.session;
    // 并发枚举和调用只建立一次登录。getSession 在需要时刷新，刷新失败不会自动重放写请求。
    this.loginAttempt ??= this.login(credentials);
    const client = await this.loginAttempt;
    this.signal.throwIfAborted();
    const { data, error } = await client.getSession();
    if (error || !data.session) throw new McpError("登录已失效，请重新连接", 401);
    this.lastSession = data.session.access_token;
    return this.lastSession;
  }

  async verify(signal: AbortSignal): Promise<Verified> {
    signal.throwIfAborted();
    const session = await this.getSession();
    const profile = await this.http.json({ path: "/auth/session", method: "GET" }, session,
      AbortSignal.any([signal, this.signal]));
    const actor = activeActor(profile);
    if (this.closed || (this.owner && this.owner !== actor.userId)) throw new McpError("会话身份已改变，请重新连接", 403);
    this.owner = actor.userId;
    return { actor, session };
  }

  /** 正常断开时只回收由本进程登录的会话，外部注入的会话仍由其原持有者管理。 */
  async disconnect() {
    if (this.closed) return;
    this.lifetime.abort();
    if (!this.loginAttempt) return;
    const client = await this.loginAttempt.catch(() => undefined);
    if (!client || !this.lastSession) return;
    await Promise.allSettled([
      this.http.json({ path: "/auth/session", method: "DELETE" }, this.lastSession, AbortSignal.timeout(2_000)),
      client.signOut({ scope: "local" }),
    ]);
  }

  async logout(session: string, signal: AbortSignal) {
    this.lifetime.abort();
    try {
      await this.http.json({ path: "/auth/session", method: "DELETE" }, session, signal);
    } finally {
      const result = await this.client?.signOut({ scope: "local" });
      if (result?.error) throw new McpError("本地连接已关闭，身份服务退出失败");
    }
    return { disconnected: true, managed_session: Boolean(this.client) };
  }
}
