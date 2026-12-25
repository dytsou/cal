// The Workers runtime adds a default cache to the standard CacheStorage.
interface CacheStorage {
  readonly default: Cache;
}
