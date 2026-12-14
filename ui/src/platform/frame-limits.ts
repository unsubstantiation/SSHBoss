/**
 * Size limits for remote frames. Viewers check every incoming frame against
 * these before decoding or allocating, so a malformed server message cannot
 * force an oversized buffer.
 */

/** Largest side of a desktop frame, in pixels. */
export const DESKTOP_MAX_DIMENSION = 8192;
/** Largest desktop frame area, in pixels (4096x4096). */
export const DESKTOP_MAX_PIXELS = 16_777_216;
/** Largest RGBA payload a desktop frame may carry. */
export const DESKTOP_MAX_FRAME_BYTES = DESKTOP_MAX_PIXELS * 4;
/** Largest encoded KDrive frame payload. */
export const KDRIVE_MAX_FRAME_BYTES = 16 * 1024 * 1024;

export function isPositiveInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

/** True for a width and height that are positive and within the desktop limits. */
export function isDesktopFrameSize(width: number, height: number): boolean {
  return isPositiveInteger(width) && isPositiveInteger(height) &&
    width <= DESKTOP_MAX_DIMENSION && height <= DESKTOP_MAX_DIMENSION &&
    width * height <= DESKTOP_MAX_PIXELS;
}
