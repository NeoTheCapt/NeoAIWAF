interface Entry<T> {
  value?: T;
  expiresAt: number;
  pending?: Promise<T>;
}

/** 每个键只发起一次加载。失效时移除整个条目，旧查询只能更新已脱离缓存的对象。 */
export class AsyncCache<T> {
  private readonly entries = new Map<string, Entry<T>>();

  constructor(private readonly ttlMs = 15_000, private readonly capacity = Infinity) {}

  get(key: string, load: () => Promise<T>): Promise<T> {
    let entry = this.entries.get(key);
    if (!entry) {
      if (this.entries.size >= this.capacity) {
        const oldest = this.entries.keys().next();
        if (!oldest.done) this.entries.delete(oldest.value);
      }
      entry = { expiresAt: 0 };
      this.entries.set(key, entry);
    }
    if (entry.pending) return entry.pending;
    if (entry.value !== undefined && Date.now() < entry.expiresAt) return Promise.resolve(entry.value);
    entry.pending = Promise.resolve().then(load).then(value => {
      entry.value = value;
      entry.expiresAt = Date.now() + this.ttlMs;
      return value;
    }).finally(() => {
      entry.pending = undefined;
      if (entry.value === undefined && this.entries.get(key) === entry) this.entries.delete(key);
    });
    return entry.pending;
  }

  peek(key: string): T | undefined {
    return this.entries.get(key)?.value;
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }
}
