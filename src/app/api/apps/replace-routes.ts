interface RouteStore {
  currentIds: () => Promise<string[]>;
  insert: () => Promise<string[]>;
  remove: (ids: string[]) => Promise<void>;
}

// 只删除替换前读取到的行。新路由写入失败时，旧配置保持可用。
export async function replaceRoutes(store: RouteStore) {
  const previous = await store.currentIds();
  const added = await store.insert();
  if (!previous.length) return;
  try {
    await store.remove(previous);
  } catch (err) {
    if (added.length) {
      try {
        await store.remove(added);
      } catch {
        throw new Error("路由替换和恢复均失败，请重新加载并核对路由");
      }
    }
    throw err;
  }
}
