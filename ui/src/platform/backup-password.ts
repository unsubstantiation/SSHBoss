/**
 * Shared client-side policy for passwords used to protect exported/imported
 * backups. Count Unicode code points for the minimum, but UTF-16 units for the
 * maximum to match the service/API contract.
 */
export function isValidBackupPassword(password: string): boolean {
  return Array.from(password).length >= 8 && password.length <= 1024;
}
