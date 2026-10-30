import { apiFetch } from '@/lib/browser-navigation';
import { fetchConfig, getCachedConfig } from '@/hooks/use-config';
import { IS_LITE } from '@/lib/lite';

/**
 * Browser half of the external password-change provider (fork feature; the
 * server half and the provider contract live in lib/external-password-change).
 */

/**
 * The same answer from the config the app already loaded, or undefined when
 * it has not loaded one yet. Lets the store decide without an await, so with
 * PASSWORD_CHANGE_URL unset the Stalwart request goes out exactly when
 * upstream sends it.
 */
export function cachedExternalPasswordChange(): boolean | undefined {
  if (IS_LITE) return false;
  const config = getCachedConfig();
  return config ? config.externalPasswordChange === true : undefined;
}

/**
 * Whether this deployment changes passwords through PASSWORD_CHANGE_URL
 * rather than Stalwart's JMAP. /api/config only carries the flag when the
 * variable is set; anything else (unset, Lite build, config unreadable)
 * keeps the upstream Stalwart path.
 */
export async function isExternalPasswordChangeEnabled(): Promise<boolean> {
  if (IS_LITE) return false;
  try {
    return (await fetchConfig()).externalPasswordChange === true;
  } catch {
    return false;
  }
}

/**
 * Change an account's password through the server route, which forwards it
 * to the provider. `slot` is the cookie slot the store captured for the
 * account (as its management requests use), so the route resolves the same
 * account the JMAP path would. Throws with the server's message on failure.
 */
export async function changePasswordViaExternalProvider(
  currentPassword: string,
  newPassword: string,
  slot: number,
): Promise<void> {
  const response = await apiFetch('/api/account/change-password', {
    method: 'POST',
    headers: { 'X-JMAP-Cookie-Slot': String(slot), 'Content-Type': 'application/json' },
    body: JSON.stringify({ currentPassword, newPassword }),
  });
  if (response.ok) return;

  let message = 'Failed to change password';
  try {
    const body = (await response.json()) as { error?: unknown } | null;
    if (typeof body?.error === 'string' && body.error) message = body.error;
  } catch {
    /* non-JSON error body */
  }
  throw new Error(message);
}
