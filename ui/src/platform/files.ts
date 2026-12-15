/**
 * File reading, base64 conversion and local download helpers shared by the
 * page, the backup/key-session controllers, the site manager and the session
 * importer.
 *
 * The helpers deliberately use `FileReader` where the page did before:
 * the WebKit in the system WebView of older Android and the jsdom the tests
 * use still lack some promise methods on `File`, and a picked or dropped file
 * that throws is a file that silently does nothing.
 */

/** Encodes bytes as base64 in bounded chunks so large backups do not overflow the argument stack. */
export function bytesToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  const chunk = 0x4000;
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + chunk, bytes.length)));
  }
  return btoa(binary);
}

/** Decodes a base64 payload into bytes. */
export function base64ToBytes(base64: string): Uint8Array {
  const raw = atob(base64 || '');
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

/** Reads a picked file as an ArrayBuffer, reporting a caller-localized error. */
export function readFileAsArrayBuffer(
  file: Blob,
  errorMessage = 'The file could not be read.',
): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error(errorMessage));
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.readAsArrayBuffer(file);
  });
}

/** Reads a picked text file, preferring `File.text()` and falling back to `FileReader`. */
export async function readFileAsText(
  file: Blob,
  errorMessage = 'The file could not be read.',
): Promise<string> {
  const source = file as Blob & { text?: () => Promise<string> };
  if (typeof source.text === 'function') {
    return await source.text();
  }
  return await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(reader.error || new Error(errorMessage));
    reader.readAsText(file);
  });
}

/** Decodes UTF-16 code units when the host has no `TextDecoder`. */
export function decodeUtf16Units(bytes: Uint8Array, littleEndian: boolean): string {
  const decoder = typeof TextDecoder !== 'undefined' ? TextDecoder : null;
  if (decoder) {
    return new decoder(littleEndian ? 'utf-16le' : 'utf-16be').decode(bytes);
  }
  let out = '';
  const end = bytes.length - (bytes.length % 2);
  for (let i = 0; i < end; i += 2) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const code = littleEndian ? b0 | (b1 << 8) : (b0 << 8) | b1;
    out += String.fromCharCode(code);
  }
  return out;
}

/**
 * Reads a picked text file, honouring a UTF-16 LE/BE byte-order mark (PuTTY
 * `.reg` exports and Windows `.ini` files) before falling back to UTF-8.
 */
export async function readFileTextWithBom(
  file: Blob,
  errorMessage = 'The file could not be read.',
): Promise<string> {
  const source = file as Blob & {
    arrayBuffer?: () => Promise<ArrayBuffer>;
    text?: () => Promise<string>;
  };
  if (typeof source.arrayBuffer === 'function') {
    const buf = await source.arrayBuffer();
    const bytes = new Uint8Array(buf);
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      return decodeUtf16Units(bytes.subarray(2), true);
    }
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      return decodeUtf16Units(bytes.subarray(2), false);
    }
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8').decode(bytes);
    }
    let utf8 = '';
    for (let i = 0; i < bytes.length; i++) utf8 += String.fromCharCode(bytes[i] ?? 0);
    try {
      return decodeURIComponent(escape(utf8));
    } catch (_) {
      return utf8;
    }
  }
  if (typeof source.text === 'function') {
    return await source.text();
  }
  return await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(reader.error || new Error(errorMessage));
    reader.readAsText(file);
  });
}

/**
 * Reads a dropped file as raw base64 through `readAsDataURL`. The WebKit in
 * the system WebView of older Android and the jsdom the tests use still lack
 * `File.arrayBuffer()`, and a drop that throws there is a drop that does
 * nothing.
 */
export function readFileAsBase64(
  file: Blob,
  errorMessage = 'The file could not be read.',
): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error || new Error(errorMessage));
    reader.onload = () => {
      const result = String(reader.result || '');
      const comma = result.indexOf(',');
      resolve(comma >= 0 ? result.substring(comma + 1) : '');
    };
    reader.readAsDataURL(file);
  });
}

/**
 * Hands bytes to the browser as a file download through a temporary object
 * URL. The blob snapshots the bytes synchronously, so callers may zero their
 * buffer after this returns.
 */
export function downloadBlobBytes(
  bytes: Uint8Array,
  filename: string,
  doc?: Document | null,
): void {
  const target = doc ?? (typeof document !== 'undefined' ? document : null);
  if (!target) return;
  const view = target.defaultView as (Window & { URL?: typeof URL }) | null;
  const urlApi = view?.URL ?? URL;
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  const objectUrl = urlApi.createObjectURL(
    new Blob([copy.buffer], { type: 'application/octet-stream' }),
  );
  const link = target.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  target.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => urlApi.revokeObjectURL(objectUrl), 1000);
}
