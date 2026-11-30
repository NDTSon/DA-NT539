import { NextRequest } from 'next/server';
import { findUserById } from './db';
import { User } from './types';

/**
 * Resolve the authenticated user from the `nt101_session` cookie.
 * Returns null if unauthenticated or if the user no longer exists.
 */
export async function getSessionUser(req: NextRequest): Promise<User | null> {
  const sessionCookie = req.cookies.get('nt101_session')?.value;
  if (!sessionCookie) return null;

  try {
    const parsed = JSON.parse(sessionCookie);
    if (!parsed?.userId) return null;
    const user = await findUserById(parsed.userId);
    return user || null;
  } catch {
    return null;
  }
}
