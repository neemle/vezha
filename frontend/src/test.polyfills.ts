function createStorage(): Storage {
  const state = new Map<string, string>();

  return {
    get length() {
      return state.size;
    },
    clear(): void {
      state.clear();
    },
    getItem(key: string): string | null {
      return state.has(key) ? state.get(key)! : null;
    },
    key(index: number): string | null {
      return Array.from(state.keys())[index] ?? null;
    },
    removeItem(key: string): void {
      state.delete(key);
    },
    setItem(key: string, value: string): void {
      state.set(key, String(value));
    },
  };
}

function ensureStorage(name: 'localStorage' | 'sessionStorage'): void {
  const existing = (globalThis as Record<string, unknown>)[name];
  if (existing && typeof (existing as Storage).getItem === 'function') {
    return;
  }

  Object.defineProperty(globalThis, name, {
    value: createStorage(),
    configurable: true,
    enumerable: true,
    writable: true,
  });
}

ensureStorage('localStorage');
ensureStorage('sessionStorage');

if (typeof window !== 'undefined'
  && typeof window.matchMedia !== 'function') {
  window.matchMedia = (query: string): MediaQueryList => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => undefined,
    removeListener: () => undefined,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    dispatchEvent: () => false,
  });
}

if (typeof globalThis.ResizeObserver !== 'function') {
  class ResizeObserverMock implements ResizeObserver {
    observe(): void {}

    unobserve(): void {}

    disconnect(): void {}
  }

  Object.defineProperty(globalThis, 'ResizeObserver', {
    value: ResizeObserverMock,
    configurable: true,
    enumerable: true,
    writable: true,
  });
}

if (typeof HTMLCanvasElement !== 'undefined') {
  Object.defineProperty(HTMLCanvasElement.prototype, 'getContext', {
    value: function getContext(contextType: string): CanvasRenderingContext2D | null {
      if (contextType !== '2d') {
        return null;
      }

      return {
        canvas: this,
        clearRect: () => undefined,
        fillRect: () => undefined,
        drawImage: () => undefined,
        getImageData: () => ({ data: new Uint8ClampedArray(), width: 0, height: 0 }),
        putImageData: () => undefined,
        createImageData: () => ({ data: new Uint8ClampedArray(), width: 0, height: 0 }),
        setTransform: () => undefined,
        resetTransform: () => undefined,
        save: () => undefined,
        restore: () => undefined,
        beginPath: () => undefined,
        moveTo: () => undefined,
        lineTo: () => undefined,
        closePath: () => undefined,
        stroke: () => undefined,
        translate: () => undefined,
        scale: () => undefined,
        arc: () => undefined,
        fill: () => undefined,
        measureText: () => ({ width: 0 }),
      } as unknown as CanvasRenderingContext2D;
    },
    configurable: true,
    enumerable: true,
    writable: true,
  });
}
