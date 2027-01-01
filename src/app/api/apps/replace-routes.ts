import { createHash } from "node:crypto";

interface RouteStore {
  currentIds: () => Promise<string[]>;
  insert: () => Promise<string[]>;
  remove: (ids: string[]) => Promise<void>;
}

export class RouteConflict extends Error {
  constructor() { super("路径路由已变化，请重新读取后核对改动"); }
}

export class RouteWriteUncertain extends Error {
  constructor() { super("无法确认路由保存结果，请重新读取路由后核对"); }
}

// 每次全量替换均创建新行。按 ID 集合生成版本号，不依赖数据库返回顺序。
export function routeVersion(ids: string[]): string {
  return ids.length ? createHash("sha256").update(JSON.stringify([...ids].sort())).digest("hex") : "empty";
}

async function undoInsert(store: RouteStore, added: string[]) {
  if (!added.length) return;
  try {
    await store.remove(added);
  } catch {
    throw new RouteWriteUncertain();
  }
}

export async function replaceRoutes(store: RouteStore, expectedVersion?: string) {
  const previous = await store.currentIds();
  if (expectedVersion !== undefined && routeVersion(previous) !== expectedVersion) throw new RouteConflict();
  const added = await store.insert();
  const version = routeVersion(added);
  if (added.length) {
    try {
      // 在移除旧行之前检查是否有并发替换。冲突时只撤销本次新增的行。
      const live = await store.currentIds();
      if (routeVersion(live) !== routeVersion([...previous, ...added])) throw new RouteConflict();
    } catch (error) {
      await undoInsert(store, added);
      throw error;
    }
  }
  if (!previous.length) return version;
  try {
    await store.remove(previous);
  } catch (error) {
    // 删除提交之后也可能断线。新集合已完整生效时返回成功，状态未知时禁止盲目补删。
    const live = await store.currentIds().catch(() => { throw new RouteWriteUncertain(); });
    if (routeVersion(live) === version) return version;
    await undoInsert(store, added);
    if (routeVersion(live.filter(id => !added.includes(id))) !== routeVersion(previous)) throw new RouteConflict();
    throw error;
  }
  return version;
}
