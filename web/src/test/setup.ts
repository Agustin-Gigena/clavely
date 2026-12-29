// Vitest setup file; tests use @testing-library/preact without extra matchers.

// Node 26 defines a global localStorage getter that shadows jsdom's own Storage
// when Vitest populates globals. Point it back at jsdom's storage for tests.
const jsdomLocalStorage = Reflect.get(globalThis, "_localStorage");
if (typeof Storage !== "undefined" && jsdomLocalStorage instanceof Storage) {
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    enumerable: true,
    get: () => jsdomLocalStorage,
  });
}
