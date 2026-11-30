import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import {
  AuthenticationChallengeRecord,
  AuthenticationChallengeState,
  User,
  CryptoAuditLog,
  PasskeyCredential,
  UserRole,
} from './types';

interface DatabaseSchema {
  users: User[];
  logs: CryptoAuditLog[];
  authChallenges: AuthenticationChallengeRecord[];
}

export const AUTH_CHALLENGE_TTL_SECONDS = 300;

export interface AuthenticationChallengeStatus {
  status: AuthenticationChallengeState;
  createdAt?: string;
  expiresAt?: string;
  usedAt?: string;
  username?: string;
  rpId?: string;
  origin?: string;
}

const DB_DIR = path.join(process.cwd(), 'data');
const DB_FILE = path.join(DB_DIR, 'db.json');

let memoryDb: DatabaseSchema | null = null;

function normalizeRolesInDb(db: DatabaseSchema): boolean {
  let changed = false;
  const hasAdmin = db.users.some((u) => u.role === 'admin');

  if (!hasAdmin && db.users.length > 0) {
    // Prefer username 'admin', otherwise the most recently active user with credentials, otherwise first user
    const explicitAdmin = db.users.find((u) => u.username.toLowerCase() === 'admin');
    let chosenAdmin = explicitAdmin;

    if (!chosenAdmin) {
      const usersWithCreds = db.users.filter((u) => u.credentials && u.credentials.length > 0);
      if (usersWithCreds.length > 0) {
        chosenAdmin = usersWithCreds.reduce((latest, cur) => {
          const latestTime = Math.max(
            0,
            ...latest.credentials.map((c) => new Date(c.lastUsedAt || c.createdAt || 0).getTime())
          );
          const curTime = Math.max(
            0,
            ...cur.credentials.map((c) => new Date(c.lastUsedAt || c.createdAt || 0).getTime())
          );
          return curTime > latestTime ? cur : latest;
        });
      } else {
        chosenAdmin = db.users[0];
      }
    }

    if (chosenAdmin) {
      chosenAdmin.role = 'admin';
      changed = true;
    }
  }

  for (const u of db.users) {
    if (!u.role) {
      u.role = u.username.toLowerCase() === 'admin' ? 'admin' : 'user';
      changed = true;
    }
  }

  return changed;
}

async function ensureDbInitialized(): Promise<DatabaseSchema> {
  if (memoryDb) {
    return memoryDb;
  }

  try {
    await fs.mkdir(DB_DIR, { recursive: true });
    const content = await fs.readFile(DB_FILE, 'utf-8');
    const parsed = JSON.parse(content) as Partial<DatabaseSchema>;
    const needsChallengeMigration = !Array.isArray(parsed.authChallenges);
    memoryDb = {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      logs: Array.isArray(parsed.logs) ? parsed.logs : [],
      authChallenges: Array.isArray(parsed.authChallenges) ? parsed.authChallenges : [],
    };
    if (normalizeRolesInDb(memoryDb) || needsChallengeMigration) {
      await persistDb();
    }
    return memoryDb!;
  } catch {
    // Initialize default db
    const initial: DatabaseSchema = {
      users: [],
      logs: [],
      authChallenges: [],
    };
    try {
      await fs.writeFile(DB_FILE, JSON.stringify(initial, null, 2), 'utf-8');
    } catch (err) {
      console.error('Failed to write initial DB file, continuing in memory:', err);
    }
    memoryDb = initial;
    return memoryDb;
  }
}

async function persistDb(): Promise<void> {
  if (!memoryDb) return;
  try {
    await fs.mkdir(DB_DIR, { recursive: true });
    await fs.writeFile(DB_FILE, JSON.stringify(memoryDb, null, 2), 'utf-8');
  } catch (err) {
    console.error('Error persisting database:', err);
  }
}

async function persistChallengeDb(): Promise<void> {
  if (!memoryDb) {
    throw new Error('Database is not initialized');
  }

  await fs.mkdir(DB_DIR, { recursive: true });
  const tempFile = `${DB_FILE}.${process.pid}.${crypto.randomUUID()}.tmp`;
  try {
    await fs.writeFile(tempFile, JSON.stringify(memoryDb, null, 2), 'utf-8');
    await fs.rename(tempFile, DB_FILE);
  } catch (error) {
    try {
      await fs.unlink(tempFile);
    } catch (cleanupError) {
      if ((cleanupError as NodeJS.ErrnoException).code !== 'ENOENT') {
        console.error('Failed to clean up temporary challenge database file:', cleanupError);
      }
    }
    throw error;
  }
}

function hashChallenge(challenge: string): string {
  return crypto.createHash('sha256').update(challenge).digest('hex');
}

function toChallengeStatus(record: AuthenticationChallengeRecord): AuthenticationChallengeStatus {
  return {
    status: record.status,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    usedAt: record.usedAt,
    username: record.username,
    rpId: record.rpId,
    origin: record.origin,
  };
}

export async function createAuthenticationChallenge(params: {
  challenge: string;
  username?: string;
  rpId: string;
  origin: string;
}): Promise<AuthenticationChallengeStatus> {
  const db = await ensureDbInitialized();
  const createdAt = new Date();
  const record: AuthenticationChallengeRecord = {
    challengeHash: hashChallenge(params.challenge),
    username: params.username?.trim() || undefined,
    rpId: params.rpId,
    origin: params.origin,
    createdAt: createdAt.toISOString(),
    expiresAt: new Date(createdAt.getTime() + AUTH_CHALLENGE_TTL_SECONDS * 1000).toISOString(),
    status: 'pending',
  };

  db.authChallenges.push(record);
  if (db.authChallenges.length > 500) {
    db.authChallenges = db.authChallenges.slice(-500);
  }
  await persistChallengeDb();
  return toChallengeStatus(record);
}

export async function getAuthenticationChallengeStatus(
  challenge: string
): Promise<AuthenticationChallengeStatus> {
  const db = await ensureDbInitialized();
  const record = db.authChallenges.find((item) => item.challengeHash === hashChallenge(challenge));
  if (!record) {
    return { status: 'unknown' };
  }

  if (record.status === 'pending' && Date.parse(record.expiresAt) <= Date.now()) {
    record.status = 'expired';
    await persistChallengeDb();
  }

  return toChallengeStatus(record);
}

export async function consumeAuthenticationChallenge(params: {
  challenge: string;
  username: string;
  rpId: string;
  origin: string;
}): Promise<{ accepted: boolean; status: AuthenticationChallengeState }> {
  const db = await ensureDbInitialized();
  const record = db.authChallenges.find((item) => item.challengeHash === hashChallenge(params.challenge));
  if (!record) {
    return { accepted: false, status: 'unknown' };
  }

  if (record.status === 'pending' && Date.parse(record.expiresAt) <= Date.now()) {
    record.status = 'expired';
    await persistChallengeDb();
    return { accepted: false, status: 'expired' };
  }

  if (record.status !== 'pending') {
    return { accepted: false, status: record.status };
  }

  if (record.rpId !== params.rpId || record.origin !== params.origin) {
    return { accepted: false, status: 'pending' };
  }

  record.status = 'used';
  record.usedAt = new Date().toISOString();
  record.username = record.username || params.username.trim();
  await persistChallengeDb();
  return { accepted: true, status: 'used' };
}

export async function findUserByUsername(username: string): Promise<User | null> {
  const db = await ensureDbInitialized();
  const normalized = username.trim().toLowerCase();
  return db.users.find((u) => u.username.toLowerCase() === normalized) || null;
}

export async function findUserById(id: string): Promise<User | null> {
  const db = await ensureDbInitialized();
  return db.users.find((u) => u.id === id) || null;
}

export async function findUserByCredentialId(credentialId: string): Promise<{ user: User; credential: PasskeyCredential } | null> {
  const db = await ensureDbInitialized();
  for (const user of db.users) {
    const cred = user.credentials.find((c) => c.id === credentialId);
    if (cred) {
      return { user, credential: cred };
    }
  }
  return null;
}

export async function determineAutoRole(username: string): Promise<UserRole> {
  const db = await ensureDbInitialized();
  if (username.trim().toLowerCase() === 'admin') {
    return 'admin';
  }
  const hasAdmin = db.users.some((u) => u.role === 'admin');
  return hasAdmin ? 'user' : 'admin';
}

export async function saveUser(user: User): Promise<void> {
  const db = await ensureDbInitialized();
  if (!user.role) {
    user.role = await determineAutoRole(user.username);
  }
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx >= 0) {
    db.users[idx] = user;
  } else {
    db.users.push(user);
  }
  await persistDb();
}

export async function deletePasskey(userId: string, credentialId: string): Promise<boolean> {
  const db = await ensureDbInitialized();
  const user = db.users.find((u) => u.id === userId);
  if (!user) return false;

  const initialCount = user.credentials.length;
  user.credentials = user.credentials.filter((c) => c.id !== credentialId);
  if (user.credentials.length !== initialCount) {
    await persistDb();
    return true;
  }
  return false;
}

export async function addCryptoAuditLog(log: CryptoAuditLog): Promise<void> {
  const db = await ensureDbInitialized();
  // Keep latest 150 logs
  db.logs.unshift(log);
  if (db.logs.length > 150) {
    db.logs = db.logs.slice(0, 150);
  }
  await persistDb();
}

export async function getCryptoAuditLogs(limit = 50): Promise<CryptoAuditLog[]> {
  const db = await ensureDbInitialized();
  return db.logs.slice(0, limit);
}

export async function deleteUser(userId: string): Promise<boolean> {
  const db = await ensureDbInitialized();
  const initialLen = db.users.length;
  db.users = db.users.filter((u) => u.id !== userId);
  if (db.users.length !== initialLen) {
    await persistDb();
    return true;
  }
  return false;
}

export async function updateDisplayName(userId: string, displayName: string): Promise<boolean> {
  const db = await ensureDbInitialized();
  const user = db.users.find((u) => u.id === userId);
  if (!user) return false;
  user.displayName = displayName;
  await persistDb();
  return true;
}

export async function getAllUsers(): Promise<User[]> {
  const db = await ensureDbInitialized();
  return db.users;
}

export async function updateUserByAdmin(
  userId: string,
  updates: { displayName?: string; role?: UserRole }
): Promise<User | null> {
  const db = await ensureDbInitialized();
  const user = db.users.find((u) => u.id === userId);
  if (!user) return null;

  if (updates.displayName && updates.displayName.trim()) {
    user.displayName = updates.displayName.trim();
  }
  if (updates.role === 'admin' || updates.role === 'user') {
    user.role = updates.role;
  }

  await persistDb();
  return user;
}

